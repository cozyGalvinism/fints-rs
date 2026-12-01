//! FinTS 3.0 Protocol State Machine (spec-aligned).
//!
//! Implements the dialog lifecycle as defined in FinTS 3.0 Formals (2017-10-06)
//! and PIN/TAN Security (2020-07-10).
//!
//! ## Dialog types (spec Chapter C)
//!
//! - **Synchronization dialog**: HKIDN + HKVVB + HKSYN → get system_id → HKEND.
//!   Marked by presence of HKSYN. Business segments are forbidden (banks return 9110).
//! - **Normal dialog**: HKIDN + HKVVB [+ HKTAN:4] → [TAN confirmation] → business ops → HKEND.
//!
//! ## State machine (spec Chapter C, Section 6)
//!
//! ```text
//!   Dialog<New>
//!       │
//!       ├── sync()           → (Dialog<Synced>, Response)      [sync dialog]
//!       │
//!       └── init()           → InitResult                      [normal dialog]
//!             ├── Opened(Dialog<Open>)                            response 0010/0020
//!             └── TanRequired(Dialog<TanPending>, TanChallenge)   response 0030/3955
//!
//!   Dialog<Synced>
//!       └── end()            → (BankParams, String)             [get params + system_id]
//!
//!   Dialog<Open>
//!       ├── send()           → SendResult                       [business segment]
//!       │     ├── Success(Response)                               response 0020
//!       │     ├── NeedTan(Dialog<TanPending>, TanChallenge)       response 0030/3955
//!       │     └── Touchdown(Response, String)                     response 3040
//!       ├── balance()/transactions()/holdings() → …::NeedTan(TanChallenge)
//!       │     └── into_tan_pending() → Dialog<TanPending>       [answer it; data in Response]
//!       └── end()            → ()                               [HKEND]
//!
//!   Dialog<TanPending>
//!       ├── poll()           → PollResult                       [HKTAN process S]
//!       │     ├── Confirmed(Dialog<Open>, Response)               response 0020
//!       │     └── Pending(Dialog<TanPending>)                     response 3955/3956
//!       ├── submit_tan()     → (Dialog<Open>, Response)         [HKTAN process 2]
//!       └── cancel()         → ()                               [HKEND]
//! ```

use std::collections::HashMap;
use std::marker::PhantomData;
use tracing::{debug, info, warn};

use chrono::NaiveDate;

use crate::error::{FinTSError, Result};
use crate::message;
use crate::parser::{self, RawSegment, DEG};
use crate::segments::response::*;
use crate::transport::FinTSConnection;
use crate::types::*;

// ═══════════════════════════════════════════════════════════════════════════════
// Typestate markers (per spec dialog states)
// ═══════════════════════════════════════════════════════════════════════════════

/// Dialog not yet started. Can transition to `Synced` or `Open`/`TanPending`.
#[derive(Debug)]
pub struct New;
/// Synchronization dialog: system_id obtained, BPD/UPD cached. No business ops allowed.
#[derive(Debug)]
pub struct Synced;
/// Dialog is open and authenticated. Business segments can be sent.
#[derive(Debug)]
pub struct Open;
/// A TAN challenge is pending (either from init or from a business segment).
#[derive(Debug)]
pub struct TanPending;

// ═══════════════════════════════════════════════════════════════════════════════
// Typed business segments — replaces raw Vec<DEG> at all internal boundaries
// ═══════════════════════════════════════════════════════════════════════════════

/// A typed FinTS business segment. Every field is validated at construction.
/// This is the ONLY way to construct segments within the crate — raw DEG
/// builders are never called directly from protocol or workflow code.
#[derive(Debug, Clone)]
pub(crate) enum Segment {
    /// HKIDN: Identifikation (dialog init)
    Identify { blz: Blz, user_id: UserId, system_id: SystemId },
    /// HKVVB: Verarbeitungsvorbereitung
    ProcessPrep { bpd_version: u16, upd_version: u16, product_id: ProductId },
    /// HKSYN: Synchronisierung (get system_id)
    Sync,
    /// HKSAL: Saldenabfrage (balance request)
    Balance { account: Account },
    /// HKKAZ: Kontoumsätze (transaction request)
    Transactions {
        account: Account,
        start_date: NaiveDate,
        end_date: NaiveDate,
        touchdown: Option<TouchdownPoint>,
    },
    /// HKWPD: Wertpapierdepotaufstellung (securities holdings request)
    Holdings {
        account: Account,
        currency: Option<Currency>,
        touchdown: Option<TouchdownPoint>,
    },
    /// HKTAN process 4: initiate TAN for a referenced segment
    TanProcess4 { reference_seg: SegmentRef, tan_medium: Option<TanMediumName> },
    /// HKTAN process S: poll decoupled TAN status
    TanPollDecoupled { task_reference: TaskReference, tan_medium: Option<TanMediumName> },
    /// HKTAN process 2: submit TAN response
    TanProcess2 { task_reference: TaskReference, tan_medium: Option<TanMediumName> },
    /// HKEND: dialog end
    End { dialog_id: DialogId },
}

impl Segment {
    /// Convert to raw DEGs using bank parameters for version selection.
    pub(crate) fn to_degs(&self, params: &BankParams) -> Vec<DEG> {
        use crate::segments::builder::*;
        match self {
            Segment::Identify { blz, user_id, system_id } => {
                hkidn(0, blz.as_str(), user_id.as_str(), system_id.as_str())
            }
            Segment::ProcessPrep { bpd_version, upd_version, product_id } => {
                hkvvb(0, *bpd_version, *upd_version, product_id.as_str())
            }
            Segment::Sync => {
                hksyn(0)
            }
            Segment::Balance { account } => {
                let version = params.supported_version("HISALS", 7).max(5);
                hksal(0, version, account.iban(), account.bic(), params.upd_account(account.iban()), None)
            }
            Segment::Transactions { account, start_date, end_date, touchdown } => {
                let version = params.supported_version("HIKAZS", 7).max(5);
                hkkaz(0, version, account.iban(), account.bic(), params.upd_account(account.iban()), *start_date, *end_date, touchdown.as_ref().map(|t| t.as_str()))
            }
            Segment::Holdings { account, currency, touchdown } => {
                let version = params.supported_version("HIWPDS", 7).max(1);
                hkwpd(0, version, account.iban(), account.bic(), currency.as_ref().map(|c| c.as_str()), touchdown.as_ref().map(|t| t.as_str()))
            }
            Segment::TanProcess4 { reference_seg, tan_medium } => {
                let version = params.hktan_version();
                hktan_process4(0, version, reference_seg.as_str(), tan_medium.as_ref().map(|t| t.as_str()))
            }
            Segment::TanPollDecoupled { task_reference, tan_medium } => {
                let version = params.hktan_version();
                hktan_process_s(0, version, task_reference.as_str(), tan_medium.as_ref().map(|t| t.as_str()))
            }
            Segment::TanProcess2 { task_reference, tan_medium } => {
                let version = params.hktan_version();
                hktan_process2(0, version, task_reference.as_str(), tan_medium.as_ref().map(|t| t.as_str()))
            }
            Segment::End { dialog_id } => {
                hkend(0, dialog_id.as_str())
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Result of dialog init — response-driven transition
// ═══════════════════════════════════════════════════════════════════════════════

/// Result of `Dialog::init()`. Per the spec, the bank either accepts the dialog
/// (0010/0020) or requires SCA (0030/3955).
pub enum InitResult {
    /// Dialog opened, no TAN needed. Ready for business segments.
    Opened(Dialog<Open>, Response),
    /// Bank requires TAN on init (SCA). Must confirm before business ops.
    TanRequired(Dialog<TanPending>, TanChallenge, Response),
}

// ═══════════════════════════════════════════════════════════════════════════════
// Result of sending a business segment — response-driven transition
// ═══════════════════════════════════════════════════════════════════════════════

/// Result of `Dialog<Open>::send()`. Per the spec, three outcomes are possible.
pub enum SendResult {
    /// 0020: Order executed. Response contains the result data (HISAL, HIKAZ, etc.).
    Success(Response),
    /// 0030/3955: TAN required for this operation. Dialog transitions to TanPending.
    NeedTan(Dialog<TanPending>, TanChallenge, Response),
    /// 3040: More data available (pagination). Response contains partial data
    /// plus a touchdown point string for the next request.
    Touchdown(Response, String),
}

// ═══════════════════════════════════════════════════════════════════════════════
// Result of polling TAN — response-driven transition
// ═══════════════════════════════════════════════════════════════════════════════

/// Result of `Dialog<TanPending>::poll()`.
pub enum PollResult {
    /// TAN confirmed. Dialog returns to Open state.
    Confirmed(Dialog<Open>, Response),
    /// TAN still pending (3955/3956). Dialog remains in TanPending.
    Pending(Dialog<TanPending>),
}

// ═══════════════════════════════════════════════════════════════════════════════
// Parsed bank response
// ═══════════════════════════════════════════════════════════════════════════════

/// Parsed response from the bank after sending a message.
#[derive(Debug)]
pub struct Response {
    /// All segments from the response (including inner HNVSD segments).
    pub segments: Vec<RawSegment>,
    /// Global response codes (from HIRMG).
    pub global_codes: Vec<ResponseCode>,
    /// Segment-specific response codes (from HIRMS).
    pub segment_codes: Vec<ResponseCode>,
}

impl Response {
    pub fn find_segments(&self, seg_type: &str) -> Vec<&RawSegment> {
        self.segments.iter().filter(|s| s.segment_type() == seg_type).collect()
    }

    pub fn find_segment(&self, seg_type: &str) -> Option<&RawSegment> {
        self.segments.iter().find(|s| s.segment_type() == seg_type)
    }

    pub fn all_codes(&self) -> impl Iterator<Item = &ResponseCode> {
        self.global_codes.iter().chain(self.segment_codes.iter())
    }

    /// 0030 = order received, TAN required.
    pub fn needs_tan(&self) -> bool {
        self.all_codes().any(|c| c.is_tan_required() || c.is_decoupled())
    }

    /// 3955 = decoupled TAN (pushTAN initiated).
    pub fn is_decoupled(&self) -> bool {
        self.all_codes().any(|c| c.is_decoupled())
    }

    /// 3955/3956 = decoupled TAN still pending.
    pub fn is_decoupled_pending(&self) -> bool {
        self.all_codes().any(|c| c.is_decoupled_pending())
    }

    /// 3076 = no strong authentication required (SCA exemption).
    pub fn has_sca_exemption(&self) -> bool {
        self.all_codes().any(|c| c.kind == ResponseCodeKind::ScaExemption)
    }

    /// 3040 = more data available (touchdown/pagination).
    /// Returns the touchdown point if found.
    pub fn touchdown(&self) -> Option<TouchdownPoint> {
        find_touchdown(&self.segment_codes)
            .or_else(|| find_touchdown(&self.global_codes))
    }

    /// HIKAZ MT940 data (booked/pending) and the 3040 touchdown, if any.
    pub fn transaction_page(&self) -> TransactionPage {
        let mt940 = extract_mt940_data(&self.segments);
        TransactionPage {
            booked: Mt940Data(mt940.booked),
            pending: Mt940Data(mt940.pending),
            touchdown: self.touchdown(),
        }
    }

    /// Parsed HISAL balance, if present.
    pub fn balance(&self) -> Option<AccountBalance> {
        self.find_segment("HISAL").and_then(parse_hisal)
    }

    /// Extract HITAN challenge from response.
    pub fn get_tan_challenge(&self) -> Option<TanChallenge> {
        if let Some(hitan) = self.find_segment("HITAN") {
            let (task_ref, challenge, hhduc) = parse_hitan(hitan);
            if !task_ref.is_empty() || !challenge.is_empty() {
                return Some(TanChallenge {
                    challenge: ChallengeText::new(challenge),
                    challenge_hhduc: hhduc.map(HhdUcData),
                    task_reference: TaskReference::new(task_ref),
                    decoupled: self.is_decoupled(),
                });
            }
        }
        None
    }

    /// Check for fatal errors. Returns `Ok(())` if no errors.
    pub fn check_errors(&self) -> Result<()> {
        for code in self.all_codes() {
            match &code.kind {
                ResponseCodeKind::PinWrong => return Err(FinTSError::PinWrong),
                ResponseCodeKind::AccountLocked => return Err(FinTSError::AccountLocked),
                k if k.is_error() => return Err(FinTSError::BankError {
                    kind: code.kind.clone(),
                    message: code.text.clone(),
                }),
                _ => {}
            }
        }
        Ok(())
    }

    /// Extract allowed TAN security functions from code 3920.
    pub fn allowed_security_functions(&self) -> Vec<SecurityFunction> {
        extract_allowed_security_functions(&self.segment_codes)
            .into_iter()
            .chain(extract_allowed_security_functions(&self.global_codes))
            .collect()
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// TAN challenge
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TanChallenge {
    pub challenge: ChallengeText,
    pub challenge_hhduc: Option<HhdUcData>,
    pub task_reference: TaskReference,
    pub decoupled: bool,
}

// ═══════════════════════════════════════════════════════════════════════════════
// Bank parameters
// ═══════════════════════════════════════════════════════════════════════════════

/// Cached bank and user parameters discovered during sync/init.
///
/// Serde-serializable so a session can be resumed without `sync()`; contains no PIN.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BankParams {
    pub bpd_version: u16,
    pub upd_version: u16,
    pub bpd_segments: Vec<RawSegment>,
    pub upd_segments: Vec<RawSegment>,
    pub tan_methods: Vec<TanMethod>,
    pub selected_security_function: SecurityFunction,
    pub selected_tan_medium: Option<TanMediumName>,
    pub accounts_from_upd: Vec<SepaAccount>,
    pub operation_tan_required: HashMap<SegmentType, bool>,
    pub allowed_security_functions: Vec<SecurityFunction>,
    pub preferred_security_function: Option<SecurityFunction>,
}

impl BankParams {
    pub fn new() -> Self {
        Self {
            bpd_version: 0, upd_version: 0,
            bpd_segments: Vec::new(), upd_segments: Vec::new(),
            tan_methods: Vec::new(),
            selected_security_function: SecurityFunction::pin_only(),
            selected_tan_medium: None,
            accounts_from_upd: Vec::new(),
            operation_tan_required: HashMap::new(),
            allowed_security_functions: Vec::new(),
            preferred_security_function: None,
        }
    }

    /// Ingest BPD/UPD/HITANS/HIPINS/HISYN from a response.
    pub fn ingest_response(&mut self, response: &Response, system_id: &mut SystemId) {
        for seg in &response.segments {
            let stype = seg.segment_type();
            match stype {
                "HIBPA" => self.bpd_version = parse_hibpa_version(seg),
                "HITANS" => self.ingest_hitans(seg),
                "HIPINS" => {
                    let m = parse_hipins(seg);
                    if !m.is_empty() {
                        info!("[FinTS] HIPINS: {} operation rules", m.len());
                        self.operation_tan_required.extend(m);
                    }
                }
                "HIUPA" => self.upd_version = parse_hiupa_version(seg),
                "HIUPD" => {
                    self.upd_segments.push(seg.clone());
                    if let Some(acc) = parse_hiupd(seg) {
                        self.accounts_from_upd.push(acc);
                    }
                }
                "HISYN" => {
                    let sid = parse_hisyn_system_id(seg);
                    if !sid.is_empty() {
                        info!("[FinTS] System ID: {}", sid);
                        *system_id = SystemId::new(sid);
                    }
                }
                _ => {
                    if stype.starts_with("HI") && stype.len() >= 5 && stype.ends_with('S') {
                        self.bpd_segments.push(seg.clone());
                    }
                }
            }
        }
        let allowed = response.allowed_security_functions();
        if !allowed.is_empty() {
            self.allowed_security_functions = allowed;
        }
    }

    /// Keep only the methods of the highest HITANS version seen; HKTAN is sent in that version.
    pub(crate) fn ingest_hitans(&mut self, seg: &RawSegment) {
        let version = seg.segment_version();
        let current = self.tan_methods.iter().map(|m| m.hktan_version).max().unwrap_or(0);
        if version < current { return; }
        if version > current { self.tan_methods.clear(); }
        for m in parse_hitans(seg) {
            self.tan_methods.retain(|o| o.security_function != m.security_function);
            self.tan_methods.push(m);
        }
    }

    /// Does the given operation require TAN (per HIPINS)? Default: true (safe).
    pub fn needs_tan(&self, segment_type: &SegmentType) -> bool {
        self.operation_tan_required.get(segment_type).copied().unwrap_or(true)
    }

    /// HKTAN version: the highest HITANS version the bank sent (7 if none known).
    pub fn hktan_version(&self) -> u16 {
        self.tan_methods.iter().map(|m| m.hktan_version).max().unwrap_or(7)
    }

    /// Highest supported version for a segment type in BPD.
    /// The HIUPD account whose IBAN matches (spaces/case ignored), if any.
    pub fn upd_account(&self, iban: &str) -> Option<&SepaAccount> {
        let norm = |s: &str| s.replace(' ', "").to_ascii_uppercase();
        let iban = norm(iban);
        self.accounts_from_upd.iter().find(|a| norm(a.iban.as_str()) == iban)
    }

    pub fn supported_version(&self, param_segment_type: &str, max_version: u16) -> u16 {
        let v = find_highest_segment_version(&self.bpd_segments, param_segment_type, max_version);
        let result = if v == 0 { max_version } else { v };
        info!("[FinTS] BPD lookup: {} → found v{} (BPD has v{}, max={})",
            param_segment_type, result, v, max_version);
        result
    }

    /// Choose the security function explicitly (e.g. "902" photoTAN). It must be in the
    /// bank's 3920 list from a previous sync/init; it is also kept as the preference so
    /// the automatic re-selection after init does not override it.
    pub fn select_security_function_explicit(&mut self, function: &SecurityFunction) -> Result<()> {
        if !self.allowed_security_functions.contains(function) {
            return Err(FinTSError::Dialog(format!(
                "security function {} not allowed by bank (3920: {:?})",
                function, self.allowed_security_functions.iter().map(|f| f.as_str()).collect::<Vec<_>>()
            )));
        }
        self.selected_security_function = function.clone();
        self.preferred_security_function = Some(function.clone());
        Ok(())
    }

    /// Select the best security function from 3920 allowed list.
    pub fn select_security_function(&mut self) {
        let allowed = &self.allowed_security_functions;
        if allowed.is_empty() { return; }

        if let Some(ref pref) = self.preferred_security_function {
            if allowed.contains(pref) {
                self.selected_security_function = pref.clone();
                return;
            }
        }

        let pin_only = SecurityFunction::pin_only();
        let methods = &self.tan_methods;
        let chosen = allowed.iter()
            .filter(|sf| *sf != &pin_only)
            .max_by_key(|sf| {
                methods.iter().find(|m| &m.security_function == *sf)
                    .map(|m| if m.is_decoupled { 2i32 } else { 1 })
                    .unwrap_or(0)
            });

        if let Some(sf) = chosen {
            info!("[FinTS] Selected security function: {}", sf);
            self.selected_security_function = sf.clone();
        }
    }

    pub fn is_decoupled(&self) -> bool {
        self.tan_methods.iter()
            .find(|m| m.security_function == self.selected_security_function)
            .map(|m| m.is_decoupled)
            .unwrap_or(false)
    }

    pub fn needs_tan_medium(&self) -> bool {
        self.tan_methods.iter()
            .find(|m| m.security_function == self.selected_security_function)
            .map(|m| m.needs_tan_medium)
            .unwrap_or(false)
    }

    pub fn decoupled_params(&self) -> (u64, u64, u32) {
        self.tan_methods.iter()
            .find(|m| m.security_function == self.selected_security_function)
            .map(|m| {
                let first = if m.wait_before_first_poll > 0 { m.wait_before_first_poll as u64 } else { 5 };
                let next = if m.wait_before_next_poll > 0 { m.wait_before_next_poll as u64 } else { 5 };
                let max = if m.decoupled_max_polls > 0 { m.decoupled_max_polls as u32 } else { 20 };
                (first, next, max)
            })
            .unwrap_or((5, 5, 20))
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Dialog<S> — the typestate dialog
// ═══════════════════════════════════════════════════════════════════════════════

pub struct Dialog<S: std::fmt::Debug> {
    connection: FinTSConnection,
    blz: Blz,
    user_id: UserId,
    pin: Pin,
    system_id: SystemId,
    product_id: ProductId,
    dialog_id: DialogId,
    message_number: u16,
    pub params: BankParams,
    _state: PhantomData<S>,
}

impl<S: std::fmt::Debug> std::fmt::Debug for Dialog<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dialog")
            .field("blz", &self.blz)
            .field("user_id", &self.user_id)
            .field("system_id", &self.system_id)
            .field("dialog_id", &self.dialog_id)
            .field("message_number", &self.message_number)
            .field("state", &std::any::type_name::<S>())
            .finish()
    }
}

// Note: Pin intentionally Debug-redacted (shows "Pin(****)")

// ── Shared internals (all states) ───────────────────────────────────────────

impl<S: std::fmt::Debug> Dialog<S> {
    pub fn system_id(&self) -> &SystemId { &self.system_id }
    pub fn bank_params(&self) -> &BankParams { &self.params }
    pub fn bank_params_mut(&mut self) -> &mut BankParams { &mut self.params }

    /// Build the standard HKIDN segment for this dialog.
    fn identify_segment(&self) -> Segment {
        Segment::Identify {
            blz: self.blz.clone(),
            user_id: self.user_id.clone(),
            system_id: self.system_id.clone(),
        }
    }

    /// Build the standard HKVVB segment for this dialog.
    fn process_prep_segment(&self) -> Segment {
        Segment::ProcessPrep {
            bpd_version: self.params.bpd_version,
            upd_version: self.params.upd_version,
            product_id: self.product_id.clone(),
        }
    }

    /// Send typed segments with PIN but no TAN.
    async fn send_segments(&mut self, segments: &[Segment]) -> Result<Response> {
        let msg_bytes = message::build_message_from_typed(
            &self.dialog_id, self.message_number,
            &self.blz, &self.user_id, &self.system_id, &self.pin,
            &self.params.selected_security_function,
            segments, &self.params,
        )?;

        let msg_str = String::from_utf8_lossy(&msg_bytes);
        let redacted = msg_str.replace(self.pin.as_str(), "***PIN***");
        info!("[FinTS] Outgoing ({} bytes): {}", msg_bytes.len(), &redacted[..redacted.len().min(500)]);

        self.message_number += 1;
        let response_bytes = self.connection.send(&msg_bytes).await?;
        parse_response(&response_bytes, self.message_number - 1)
    }

    /// Send typed segments with an explicit TAN value in HNSHA.
    async fn send_segments_with_tan(&mut self, segments: &[Segment], tan: &str) -> Result<Response> {
        let msg_bytes = message::build_message_from_typed_with_tan(
            &self.dialog_id, self.message_number,
            &self.blz, &self.user_id, &self.system_id, &self.pin,
            tan, &self.params.selected_security_function,
            segments, &self.params,
        )?;
        self.message_number += 1;
        let response_bytes = self.connection.send(&msg_bytes).await?;
        parse_response(&response_bytes, self.message_number - 1)
    }

    async fn send_end(&mut self) -> Result<()> {
        if !self.dialog_id.is_assigned() { return Ok(()); }
        debug!("Ending dialog {}", self.dialog_id);
        let msg_bytes = message::build_end_message(
            &self.dialog_id, self.message_number,
            &self.blz, &self.user_id, &self.system_id, &self.pin,
            &self.params.selected_security_function,
            &self.params,
        )?;
        self.message_number += 1;
        let _ = self.connection.send(&msg_bytes).await;
        self.dialog_id = DialogId::unassigned();
        Ok(())
    }

    fn extract_dialog_id(&mut self, response: &Response) {
        if let Some(hnhbk) = response.find_segment("HNHBK") {
            let new_id = hnhbk.deg(3).get_str(0);
            if !new_id.is_empty() && new_id != "0" {
                self.dialog_id = DialogId::new(new_id);
            }
        }
    }

    fn transition<T: std::fmt::Debug>(self) -> Dialog<T> {
        Dialog {
            connection: self.connection, blz: self.blz, user_id: self.user_id,
            pin: self.pin, system_id: self.system_id, product_id: self.product_id,
            dialog_id: self.dialog_id, message_number: self.message_number,
            params: self.params, _state: PhantomData,
        }
    }
}

// ── Dialog<New> ─────────────────────────────────────────────────────────────

impl Dialog<New> {
    pub fn new(url: &str, blz: &Blz, user_id: &UserId, pin: &Pin, product_id: &ProductId) -> Result<Self> {
        Ok(Self {
            connection: FinTSConnection::new(url)?,
            blz: blz.clone(), user_id: user_id.clone(),
            pin: pin.clone(), system_id: SystemId::unassigned(),
            product_id: product_id.clone(),
            dialog_id: DialogId::unassigned(), message_number: 1,
            params: BankParams::new(), _state: PhantomData,
        })
    }

    pub fn with_system_id(mut self, system_id: &SystemId) -> Self {
        self.system_id = system_id.clone(); self
    }

    pub fn with_params(mut self, params: &BankParams) -> Self {
        self.params = params.clone(); self
    }
        
    pub fn with_security_function(mut self, function: SecurityFunction) -> Self {
        self.params.selected_security_function = function;
        self
    }

    pub fn with_tan_medium(mut self, medium: &TanMediumName) -> Self {
        self.params.selected_tan_medium = Some(medium.clone()); self
    }

    /// Synchronization dialog (spec: Initialisierung mit Synchronisierung).
    ///
    /// Sends HKIDN + HKVVB + HKSYN (mode=0 for new system_id).
    /// The bank responds with BPD, UPD, HITANS, HIPINS, and HISYN(system_id).
    /// This dialog is ONLY for synchronization — no business segments allowed.
    pub async fn sync(mut self) -> Result<(Dialog<Synced>, Response)> {
        info!("[FinTS] Sync dialog: BLZ={} user={} system_id={}", self.blz, self.user_id, self.system_id);

        let segments = [
            self.identify_segment(),
            self.process_prep_segment(),
            Segment::Sync,
        ];

        let response = self.send_segments(&segments).await?;
        self.extract_dialog_id(&response);
        self.params.ingest_response(&response, &mut self.system_id);
        self.params.select_security_function();

        // Check for fatal errors (sync dialog should not require TAN)
        if !response.needs_tan() {
            response.check_errors()?;
        }

        // Log all BPD parameter segments for diagnostics
        let bpd_summary: Vec<String> = self.params.bpd_segments.iter()
            .map(|s| format!("{}:v{}", s.segment_type(), s.segment_version()))
            .collect();
        info!("[FinTS] Sync complete: BPD v{}, {} TAN methods, system_id={}",
            self.params.bpd_version, self.params.tan_methods.len(), self.system_id);
        info!("[FinTS] BPD segments ({}): {}", bpd_summary.len(), bpd_summary.join(", "));

        Ok((self.transition(), response))
    }

    /// Normal dialog initialization (spec: Dialoginitialisierung).
    ///
    /// Sends HKIDN + HKVVB + HKTAN(process=4, ref=HKIDN).
    /// Response-driven: returns `InitResult::Opened` or `InitResult::TanRequired`
    /// based on the bank's response codes.
    pub async fn init(mut self) -> Result<InitResult> {
        let medium = self.params.selected_tan_medium.clone();
        info!("[FinTS] Init dialog: BLZ={} security_fn={}", self.blz, self.params.selected_security_function);

        let segments = [
            self.identify_segment(),
            self.process_prep_segment(),
            Segment::TanProcess4 { reference_seg: SegmentRef::new("HKIDN"), tan_medium: medium },
        ];

        let response = self.send_segments(&segments).await?;
        self.extract_dialog_id(&response);
        self.params.ingest_response(&response, &mut self.system_id);

        let allowed = response.allowed_security_functions();
        if !allowed.is_empty() {
            self.params.allowed_security_functions = allowed;
            self.params.select_security_function();
        }

        for c in response.all_codes() {
            info!("[FinTS] Init: {} - {}", c.code(), c.text);
        }

        // Response-driven transition per spec:
        if response.needs_tan() {
            if let Some(challenge) = response.get_tan_challenge() {
                // 0030/3955: TAN required on init → TanPending
                let challenge = TanChallenge {
                    decoupled: challenge.decoupled || self.params.is_decoupled(),
                    ..challenge
                };
                info!("[FinTS] Init requires TAN: decoupled={}", challenge.decoupled);
                return Ok(InitResult::TanRequired(self.transition(), challenge, response));
            }
        }

        // 0010/0020 or 3076: dialog opened, no TAN needed → Open
        response.check_errors()?;
        info!("[FinTS] Init opened without TAN");
        Ok(InitResult::Opened(self.transition(), response))
    }

    /// Initialize WITHOUT HKTAN — PIN-only. Used when bank doesn't require SCA.
    pub async fn init_no_tan(mut self) -> Result<(Dialog<Open>, Response)> {
        info!("[FinTS] Init (no HKTAN)");
        let segments = [
            self.identify_segment(),
            self.process_prep_segment(),
        ];

        let response = self.send_segments(&segments).await?;
        self.extract_dialog_id(&response);
        self.params.ingest_response(&response, &mut self.system_id);
        response.check_errors()?;
        Ok((self.transition(), response))
    }
}

// ── Dialog<Synced> ──────────────────────────────────────────────────────────

impl Dialog<Synced> {
    /// End the sync dialog. Returns bank params and system_id for use in normal dialogs.
    pub async fn end(mut self) -> Result<(BankParams, SystemId)> {
        self.send_end().await.ok();
        Ok((self.params, self.system_id))
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Account — validated account identifier (IBAN + BIC, both required)
// ═══════════════════════════════════════════════════════════════════════════════

/// A validated bank account identifier (Kontoverbindung International).
///
/// Both IBAN and BIC are required and non-empty. This is enforced at
/// construction time — you cannot create an `Account` with a missing BIC.
/// All typed business operations on `Dialog<Open>` take `&Account`,
/// making it a compile error to pass raw strings that might be empty.
///
/// ```
/// use fints::protocol::Account;
///
/// // This works:
/// let acc = Account::new("DE89370400440532013000", "COBADEFFXXX").unwrap();
///
/// // This fails at construction time:
/// let bad = Account::new("DE89370400440532013000", "");
/// assert!(bad.is_err());
/// ```
#[derive(Debug, Clone)]
pub struct Account {
    iban: Iban,
    bic: Bic,
}

impl Account {
    /// Create a validated account. Returns `Err` if IBAN or BIC is empty.
    pub fn new(iban: &str, bic: &str) -> Result<Self> {
        if iban.is_empty() {
            return Err(FinTSError::Dialog("IBAN must not be empty".into()));
        }
        if bic.is_empty() {
            return Err(FinTSError::Dialog("BIC must not be empty. Please set the BIC in the account settings.".into()));
        }
        Ok(Self { iban: Iban::new(iban), bic: Bic::new(bic) })
    }

    pub fn iban(&self) -> &str { self.iban.as_str() }
    pub fn bic(&self) -> &str { self.bic.as_str() }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Typed business operation results
// ═══════════════════════════════════════════════════════════════════════════════

/// Result of a balance request.
pub enum BalanceResult {
    /// Balance retrieved successfully.
    Success(AccountBalance),
    /// Bank requires TAN for this operation.
    NeedTan(TanChallenge),
    /// No balance data in response (unexpected but not fatal).
    Empty,
}

/// Result of a transaction request (single page).
pub struct TransactionPage {
    /// MT940 booked transaction data.
    pub booked: Mt940Data,
    /// MT940 pending transaction data.
    pub pending: Mt940Data,
    /// If Some, more data is available — call `transactions()` again with this value.
    pub touchdown: Option<TouchdownPoint>,
}

/// Result of a transaction request.
pub enum TransactionResult {
    /// Transaction data retrieved (may need more pages via touchdown).
    Success(TransactionPage),
    /// Bank requires TAN for this operation.
    NeedTan(TanChallenge),
}

/// Result of a single securities holdings request page.
pub struct HoldingsPage {
    /// Parsed securities positions.
    pub holdings: Vec<SecurityHolding>,
    /// If Some, more data is available — call `holdings()` again with this value.
    pub touchdown: Option<TouchdownPoint>,
}

/// Result of a holdings request.
pub enum HoldingsResult {
    /// Holdings data retrieved (may need more pages via touchdown).
    Success(HoldingsPage),
    /// Bank requires TAN for this operation.
    NeedTan(TanChallenge),
    /// No holdings data in response (depot may be empty or segment not supported).
    Empty,
}

// ── Dialog<Open> ─────────────────────────────────────────────────────────────

impl Dialog<Open> {
    /// Request account balance (HKSAL).
    ///
    /// Takes a validated `Account` — IBAN and BIC are guaranteed non-empty.
    /// Automatically selects the correct HKSAL version from BPD and bundles
    /// HKTAN:4 when HIPINS says TAN is required for this operation.
    pub async fn balance(&mut self, account: &Account) -> Result<BalanceResult> {
        let hksal = SegmentType::new("HKSAL");
        let needs_tan = self.params.needs_tan(&hksal);
        let mut segments = vec![
            Segment::Balance { account: account.clone() },
        ];
        if needs_tan {
            info!("[FinTS] balance: HKSAL + HKTAN:4 (HIPINS: TAN required)");
            segments.push(Segment::TanProcess4 {
                reference_seg: SegmentRef::new("HKSAL"),
                tan_medium: self.params.selected_tan_medium.clone(),
            });
        } else {
            info!("[FinTS] balance: HKSAL (HIPINS: PIN-only)");
        }

        let response = self.send_segments(&segments).await?;

        for c in response.all_codes() {
            if c.is_error() || c.is_warning() {
                info!("[FinTS] HKSAL: {} - {}", c.code(), c.text);
            }
        }

        // TAN required but no exemption
        if response.needs_tan() && !response.has_sca_exemption() {
            if let Some(challenge) = response.get_tan_challenge() {
                return Ok(BalanceResult::NeedTan(challenge));
            }
        }

        // Check errors
        response.check_errors()?;

        Ok(response.balance().map_or(BalanceResult::Empty, BalanceResult::Success))
    }

    /// Request account transactions (HKKAZ) — single page.
    ///
    /// Takes a validated `Account`. For pagination, pass the `touchdown` value
    /// from a previous `TransactionPage` — pass `None` for the first request.
    /// HKTAN:4 is bundled on every page (first and touchdown) when HIPINS requires a TAN for HKKAZ,
    /// as python-fints does; comdirect rejects a touchdown page without it (9370).
    pub async fn transactions(
        &mut self,
        account: &Account,
        start_date: NaiveDate,
        end_date: NaiveDate,
        touchdown: Option<&TouchdownPoint>,
    ) -> Result<TransactionResult> {
        let is_first = touchdown.is_none();
        let hkkaz = SegmentType::new("HKKAZ");
        let needs_tan = self.params.needs_tan(&hkkaz);

        let mut segments = vec![
            Segment::Transactions {
                account: account.clone(),
                start_date,
                end_date,
                touchdown: touchdown.cloned(),
            },
        ];

        if needs_tan {
            info!("[FinTS] transactions: HKKAZ + HKTAN:4 (HIPINS: TAN required)");
            segments.push(Segment::TanProcess4 {
                reference_seg: SegmentRef::new("HKKAZ"),
                tan_medium: self.params.selected_tan_medium.clone(),
            });
        } else if is_first {
            info!("[FinTS] transactions: HKKAZ (HIPINS: PIN-only)");
        }

        let response = self.send_segments(&segments).await?;

        for c in response.all_codes() {
            if c.is_error() || c.is_warning() {
                info!("[FinTS] HKKAZ: {} - {}", c.code(), c.text);
            }
        }

        // TAN required but no exemption
        if response.needs_tan() && !response.has_sca_exemption() {
            if let Some(challenge) = response.get_tan_challenge() {
                return Ok(TransactionResult::NeedTan(challenge));
            }
        }

        // Check errors
        response.check_errors()?;

        Ok(TransactionResult::Success(response.transaction_page()))
    }

    /// Request securities holdings (HKWPD).
    ///
    /// Takes a validated `Account` — IBAN and BIC are guaranteed non-empty.
    /// Automatically selects the correct HKWPD version from BPD.
    /// Pass `touchdown` from a previous `HoldingsPage` for pagination,
    /// or `None` for the first request.
    pub async fn holdings(
        &mut self,
        account: &Account,
        currency: Option<&Currency>,
        touchdown: Option<&TouchdownPoint>,
    ) -> Result<HoldingsResult> {
        let is_first = touchdown.is_none();
        let hkwpd = SegmentType::new("HKWPD");
        let needs_tan = self.params.needs_tan(&hkwpd);

        let mut segments = vec![
            Segment::Holdings {
                account: account.clone(),
                currency: currency.cloned(),
                touchdown: touchdown.cloned(),
            },
        ];

        if needs_tan {
            info!("[FinTS] holdings: HKWPD + HKTAN:4 (HIPINS: TAN required)");
            segments.push(Segment::TanProcess4 {
                reference_seg: SegmentRef::new("HKWPD"),
                tan_medium: self.params.selected_tan_medium.clone(),
            });
        } else if is_first {
            info!("[FinTS] holdings: HKWPD (HIPINS: PIN-only)");
        }

        let response = self.send_segments(&segments).await?;

        for c in response.all_codes() {
            if c.is_error() || c.is_warning() {
                info!("[FinTS] HKWPD: {} - {}", c.code(), c.text);
            }
        }

        // TAN required but no exemption
        if response.needs_tan() && !response.has_sca_exemption() {
            if let Some(challenge) = response.get_tan_challenge() {
                return Ok(HoldingsResult::NeedTan(challenge));
            }
        }

        // Check errors
        response.check_errors()?;

        // Parse HIWPD segments
        let holdings = parse_hiwpd(&response.segments);
        let td = response.touchdown();

        if holdings.is_empty() && td.is_none() {
            return Ok(HoldingsResult::Empty);
        }

        Ok(HoldingsResult::Success(HoldingsPage {
            holdings,
            touchdown: td,
        }))
    }

    /// The bank answered the last business request (`balance`, `transactions`,
    /// `holdings`) with `NeedTan`: the dialog now waits for that TAN. Answer it with
    /// `submit_tan` (process 2) or `poll` (decoupled); the returned `Response` carries
    /// the business data (`Response::transaction_page`, `Response::balance`).
    pub fn into_tan_pending(self) -> Dialog<TanPending> {
        self.transition()
    }

    /// End the dialog.
    pub async fn end(mut self) -> Result<()> {
        self.send_end().await
    }
}

// ── Dialog<TanPending> ──────────────────────────────────────────────────────

impl Dialog<TanPending> {
    /// Poll decoupled TAN status (HKTAN process S).
    /// Per spec: sends HKTAN alone, no business segments.
    /// Returns `Confirmed` (→ Open) or `Pending` (→ still TanPending).
    pub async fn poll(mut self, task_reference: &TaskReference) -> Result<PollResult> {
        let segments = [
            Segment::TanPollDecoupled {
                task_reference: task_reference.clone(),
                tan_medium: self.params.selected_tan_medium.clone(),
            },
        ];

        let response = self.send_segments(&segments).await?;

        for c in response.all_codes() {
            info!("[FinTS] Poll: {} - {}", c.code(), c.text);
        }

        // 3955/3956: still pending
        if response.is_decoupled_pending() {
            return Ok(PollResult::Pending(self));
        }

        // Check for errors (9xxx)
        response.check_errors()?;

        // 0020: confirmed → Open
        self.params.ingest_response(&response, &mut self.system_id);
        Ok(PollResult::Confirmed(self.transition(), response))
    }

    /// Submit TAN for process 2 (non-decoupled: chipTAN, SMS-TAN).
    /// TAN value is included in HNSHA.
    pub async fn submit_tan(mut self, task_reference: &TaskReference, tan: &str) -> Result<(Dialog<Open>, Response)> {
        let segments = [
            Segment::TanProcess2 {
                task_reference: task_reference.clone(),
                tan_medium: self.params.selected_tan_medium.clone(),
            },
        ];

        let response = self.send_segments_with_tan(&segments, tan).await?;
        response.check_errors()?;
        self.params.ingest_response(&response, &mut self.system_id);
        Ok((self.transition(), response))
    }

    /// Cancel: end dialog without completing TAN.
    pub async fn cancel(mut self) -> Result<()> {
        self.send_end().await
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Response parsing
// ═══════════════════════════════════════════════════════════════════════════════

fn parse_response(data: &[u8], expected_msg_num: u16) -> Result<Response> {
    let outer_segments = parser::parse_message(data)?;

    if let Some(hnhbk) = outer_segments.iter().find(|s| s.segment_type() == "HNHBK") {
        let resp_num = hnhbk.deg(4).get_str(0);
        let expected = expected_msg_num.to_string();
        if resp_num != expected && !resp_num.is_empty() {
            warn!("Message number mismatch: expected {}, got {}", expected, resp_num);
        }
    }

    let mut all_segments = Vec::new();
    for seg in &outer_segments {
        if seg.segment_type() == "HNVSD" {
            let binary = seg.deg(1).get(0).as_bytes().ok_or_else(|| {
                FinTSError::InvalidResponse("HNVSD segment without binary payload".into())
            })?;
            // Fixed message: never echo payload bytes (may contain account data).
            let inner = parser::parse_inner_segments(binary)
                .map_err(|_| FinTSError::InvalidResponse("HNVSD payload could not be parsed".into()))?;
            all_segments.extend(inner);
        } else {
            all_segments.push(seg.clone());
        }
    }

    let mut global_codes = Vec::new();
    let mut segment_codes = Vec::new();
    for seg in &all_segments {
        match seg.segment_type() {
            "HIRMG" => global_codes.extend(ResponseCode::parse_from_segment(seg)),
            "HIRMS" => segment_codes.extend(ResponseCode::parse_from_segment(seg)),
            _ => {}
        }
    }

    Ok(Response { segments: all_segments, global_codes, segment_codes })
}

#[cfg(test)]
mod parse_response_tests {
    use super::*;

    fn hnvsd(inner: &[u8]) -> Vec<u8> {
        let mut v = format!("HNHBK:1:3+0+300+0+1'HNVSD:999:1+@{}@", inner.len()).into_bytes();
        v.extend_from_slice(inner);
        v.extend_from_slice(b"'HNHBS:3:1+1'");
        v
    }

    #[test]
    fn parses_inner_segments() {
        let r = parse_response(&hnvsd(b"HIRMG:3:2+0010::ok'"), 1).unwrap();
        assert_eq!(r.global_codes.len(), 1);
    }

    #[test]
    fn unparseable_hnvsd_payload_is_error() {
        let r = parse_response(&hnvsd(b"HIRMG:3:2+@99@x'"), 1);
        assert!(matches!(r, Err(FinTSError::InvalidResponse(_))));
    }

    #[test]
    fn hnvsd_without_binary_is_error() {
        let r = parse_response(b"HNHBK:1:3+0+300+0+1'HNVSD:999:1+text'HNHBS:3:1+1'", 1);
        assert!(matches!(r, Err(FinTSError::InvalidResponse(_))));
    }
}

#[cfg(test)]
mod upd_ktv_tests {
    use super::*;

    fn params_with_upd() -> BankParams {
        let mut p = BankParams::new();
        p.bpd_segments = parser::parse_message(b"HISALS:14:5:4+999+1'HIKAZS:13:5:4+999+1+540:J:N'").unwrap();
        let resp = Response {
            segments: parser::parse_message(
                b"HIUPD:58:6:4+1234567:00:280:20041144+DE02200411440001234567+kunde+1+EUR+Max Muster++Girokonto'",
            )
            .unwrap(),
            global_codes: Vec::new(),
            segment_codes: Vec::new(),
        };
        p.ingest_response(&resp, &mut SystemId::new(""));
        p
    }

    fn wire(degs: &[DEG]) -> String {
        String::from_utf8(crate::serializer::serialize_segment(degs).unwrap()).unwrap()
    }

    #[test]
    fn hiupd_keeps_ktv_verbatim() {
        let p = params_with_upd();
        let a = &p.accounts_from_upd[0];
        assert_eq!(a.account_number, "1234567");
        assert_eq!(a.sub_account, "00");
        assert_eq!(a.country_code, "280");
        assert_eq!(a.blz.as_str(), "20041144");
    }

    #[test]
    fn balance_v5_uses_matching_upd_account() {
        let p = params_with_upd();
        let acc = Account::new("DE02200411440001234567", "COBADEHD001").unwrap();
        let mut degs = Segment::Balance { account: acc }.to_degs(&p);
        degs[0] = crate::segments::builder::seg_header("HKSAL", 3, 5);
        assert_eq!(wire(&degs), "HKSAL:3:5+1234567:00:280:20041144+N'");
    }

    #[test]
    fn balance_v5_without_upd_match_falls_back_to_iban() {
        let p = params_with_upd();
        let acc = Account::new("DE89370400440532013000", "COBADEFFXXX").unwrap();
        let mut degs = Segment::Balance { account: acc }.to_degs(&p);
        degs[0] = crate::segments::builder::seg_header("HKSAL", 3, 5);
        assert_eq!(wire(&degs), "HKSAL:3:5+0532013000::280:37040044+N'");
    }

    #[test]
    fn sepa_account_without_country_code_deserializes() {
        let json = r#"{"iban":"DE1","bic":"X","account_number":"1","sub_account":"","blz":"2","owner":null,"product_name":null,"currency":null}"#;
        let a: SepaAccount = serde_json::from_str(json).unwrap();
        assert_eq!(a.country_code, "");
    }
}

#[cfg(test)]
mod bank_params_serde_tests {
    use super::*;

    #[test]
    fn bank_params_json_round_trip() {
        let mut p = BankParams::new();
        p.bpd_version = 7;
        p.upd_version = 3;
        p.bpd_segments.push(RawSegment { degs: vec![DEG(vec![parser::DataElement::Text("HIBPA".into())])] });
        p.tan_methods.push(TanMethod {
            security_function: SecurityFunction::new("923"),
            tan_process: TanProcess::TwoStep,
            name: "pushTAN".into(),
            needs_tan_medium: true,
            decoupled_max_polls: 12,
            wait_before_first_poll: 7,
            wait_before_next_poll: 3,
            is_decoupled: true,
            hktan_version: 7,
            max_tan_length: 0,
        });
        p.selected_security_function = SecurityFunction::new("923");
        p.selected_tan_medium = Some(TanMediumName::new("iPhone"));
        p.operation_tan_required.insert(SegmentType::new("HKSAL"), false);
        p.operation_tan_required.insert(SegmentType::new("HKCCS"), true);
        p.allowed_security_functions = vec![SecurityFunction::new("923")];
        p.preferred_security_function = Some(SecurityFunction::new("923"));

        let json = serde_json::to_string(&p).unwrap();
        let q: BankParams = serde_json::from_str(&json).unwrap();

        assert_eq!(q.bpd_version, 7);
        assert_eq!(q.upd_version, 3);
        assert_eq!(q.bpd_segments, p.bpd_segments);
        assert_eq!(q.tan_methods.len(), 1);
        assert_eq!(q.tan_methods[0].name, "pushTAN");
        assert_eq!(q.selected_security_function, p.selected_security_function);
        assert_eq!(q.selected_tan_medium, p.selected_tan_medium);
        assert_eq!(q.operation_tan_required, p.operation_tan_required);
        assert_eq!(q.allowed_security_functions, p.allowed_security_functions);
        assert_eq!(q.preferred_security_function, p.preferred_security_function);
        assert_eq!(q.decoupled_params(), (7, 3, 12));
        assert_eq!(q.decoupled_params(), p.decoupled_params());
        assert!(!q.needs_tan(&SegmentType::new("HKSAL")));
        assert!(q.needs_tan(&SegmentType::new("HKCCS")));
        assert!(q.needs_tan(&SegmentType::new("HKXXX")));
    }
}

#[cfg(test)]
mod hktan_version_tests {
    use super::*;

    const COMDIRECT_HITANS6: &str = "HITANS:38:6:4+1+1+1+N:N:0:901:2:TechnicalId901:::mobileTAN-Verfahren:6:1:Freigabe durch mobileTAN:1:N:4:N:0:0:N:N:00:0:N::902:2:MS1.0.0:::photoTAN-Verfahren:7:1:Freigabe durch photoTAN:1:N:4:N:0:0:N:N:00:0:N:'";
    const HITANS7: &str = "HITANS:39:7:4+1+1+1+N:N:0:923:2:DecoupledPush:Decoupled::pushTAN 2.0:99:1:Freigabe:99:N:2:N:0:0:N:N:00:0:N:1:180:5:2:J:J'";

    fn seg(s: &str) -> RawSegment {
        parser::parse_message(s.as_bytes()).unwrap().remove(0)
    }

    fn comdirect() -> BankParams {
        let mut p = BankParams::new();
        p.ingest_hitans(&seg(COMDIRECT_HITANS6));
        p.ingest_hitans(&seg(COMDIRECT_HITANS6)); // sync + init both deliver it
        p.allowed_security_functions = vec![SecurityFunction::new("902"), SecurityFunction::new("901")];
        p
    }

    fn wire(segments: &[Segment], p: &BankParams) -> Vec<String> {
        segments.iter()
            .map(|s| String::from_utf8(crate::serializer::serialize_segment(&s.to_degs(p)).unwrap()).unwrap())
            .collect()
    }

    #[test]
    fn hktan_version_is_highest_hitans_version() {
        let mut p = comdirect();
        assert_eq!(p.tan_methods.len(), 2, "duplicate HITANS must not duplicate methods");
        // No method selected yet (999): still the bank's only HITANS version, never a blind 7.
        assert_eq!(p.hktan_version(), 6);
        p.select_security_function();
        assert_ne!(p.selected_security_function, SecurityFunction::pin_only());
        assert_eq!(p.hktan_version(), 6);

        // A bank offering v6 and v7 gets v7; lower versions are dropped whatever the order.
        let mut q = BankParams::new();
        q.ingest_hitans(&seg(HITANS7));
        q.ingest_hitans(&seg(COMDIRECT_HITANS6));
        assert_eq!(q.hktan_version(), 7);
        assert!(q.tan_methods.iter().all(|m| m.hktan_version == 7));
        let mut r = BankParams::new();
        r.ingest_hitans(&seg(COMDIRECT_HITANS6));
        r.ingest_hitans(&seg(HITANS7));
        assert_eq!(r.tan_methods.len(), 1);
        assert_eq!(r.hktan_version(), 7);
    }

    #[test]
    fn explicit_security_function_must_be_in_3920() {
        let mut p = comdirect();
        assert!(p.select_security_function_explicit(&SecurityFunction::new("912")).is_err());
        assert_eq!(p.selected_security_function, SecurityFunction::pin_only());
        p.select_security_function_explicit(&SecurityFunction::new("902")).unwrap();
        // Survives the automatic re-selection after init's 3920.
        p.select_security_function();
        assert_eq!(p.selected_security_function.as_str(), "902");
        assert!(BankParams::new().select_security_function_explicit(&SecurityFunction::new("902")).is_err());
    }

    #[test]
    fn comdirect_hktan_segments_are_v6() {
        let mut p = comdirect();
        p.select_security_function();
        let w = wire(&[
            Segment::TanProcess4 { reference_seg: SegmentRef::new("HKIDN"), tan_medium: None },
            Segment::TanProcess2 { task_reference: TaskReference::new("TASKREF123"), tan_medium: None },
        ], &p);
        assert_eq!(w, ["HKTAN:0:6+4+HKIDN'", "HKTAN:0:6+2++++TASKREF123+N'"]);
    }

    #[test]
    fn submit_tan_message_has_hktan2_v6_and_tan_in_hnsha() {
        let mut p = comdirect();
        p.selected_security_function = SecurityFunction::new("902");
        let msg = message::build_message_from_typed_with_tan(
            &DialogId::new("DIALOG1"), 2, &Blz::new("20041144"), &UserId::new("user"),
            &SystemId::new("SYS1"), &Pin::new("12345"), "654321", &p.selected_security_function,
            &[Segment::TanProcess2 { task_reference: TaskReference::new("TASKREF123"), tan_medium: None }],
            &p,
        ).unwrap();
        let raw = String::from_utf8_lossy(&msg);
        assert!(raw.contains("HKTAN:3:6+2++++TASKREF123+N'"), "{raw}");
        assert!(raw.contains("+12345:654321'"), "TAN must travel in HNSHA: {raw}");
        assert!(raw.contains("HNSHK:2:4+PIN:2+902+"), "{raw}");
    }
}

#[cfg(test)]
mod business_tan_tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Serves `replies` in order, one per HTTP request; records each decoded request.
    async fn bank(replies: Vec<Vec<u8>>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            for reply in replies {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let body = loop {
                    let mut chunk = [0u8; 8192];
                    let n = sock.read(&mut chunk).await.unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(i) = text.find("\r\n\r\n") {
                        let len: usize = text.lines()
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                            .unwrap_or(0);
                        if buf.len() >= i + 4 + len { break buf[i + 4..i + 4 + len].to_vec(); }
                    }
                };
                log.lock().unwrap().push(String::from_utf8_lossy(&B64.decode(&body).unwrap()).to_string());
                let out = B64.encode(&reply);
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", out.len());
                sock.write_all(head.as_bytes()).await.unwrap();
                sock.write_all(out.as_bytes()).await.unwrap();
                let _ = sock.shutdown().await;
            }
        });
        (url, seen)
    }

    fn reply(inner: &[u8]) -> Vec<u8> {
        let mut v = b"HNHBK:1:3+000000000000+300+DIALOG1+1'".to_vec();
        v.extend_from_slice(inner);
        v.extend_from_slice(b"HNHBS:9:1+1'");
        v
    }

    fn hikaz(mt940: &str) -> Vec<u8> {
        format!("HIKAZ:5:5:3+@{}@{}'", mt940.len(), mt940).into_bytes()
    }

    async fn open_dialog(url: &str) -> Dialog<Open> {
        let mut p = BankParams::new();
        p.bpd_segments = parser::parse_message(b"HIKAZS:13:5:4+999+1+540:J:N'").unwrap();
        p.ingest_hitans(&parser::parse_message(
            b"HITANS:38:6:4+1+1+1+N:N:0:902:2:MS1.0.0:::photoTAN-Verfahren:7:1:Freigabe durch photoTAN:1:N:4:N:0:0:N:N:00:0:N:'",
        ).unwrap()[0]);
        p.selected_security_function = SecurityFunction::new("902");
        let mut d = Dialog::new(url, &Blz::new("20041144"), &UserId::new("user"), &Pin::new("12345"), &ProductId::new("PROD"))
            .unwrap()
            .with_system_id(&SystemId::new("SYS1"))
            .with_params(&p);
        d.dialog_id = DialogId::new("DIALOG1");
        d.message_number = 2;
        d.transition()
    }

    fn account() -> Account {
        Account::new("DE02200411440001234567", "COBADEHD001").unwrap()
    }

    const TAN_DEMAND: &[u8] = b"HIRMG:2:2+0010::Nachricht entgegengenommen'HIRMS:3:2:4+0030::Auftrag empfangen - Sicherheitsfreigabe erforderlich'HITAN:4:6:4+4++TASKREF1+Bitte photoTAN eingeben'";

    #[tokio::test]
    async fn hkkaz_tan_demand_is_answered_and_yields_hikaz() {
        let mut ok = b"HIRMG:2:2+0010::ok'HIRMS:3:2:3+0020::Auftrag ausgefuehrt'".to_vec();
        ok.extend(hikaz(":20:OLD\r\n"));
        let (url, seen) = bank(vec![reply(TAN_DEMAND), reply(&ok)]).await;
        let from = NaiveDate::from_ymd_opt(2025, 6, 1).unwrap();
        let to = NaiveDate::from_ymd_opt(2026, 12, 1).unwrap();

        let mut d = open_dialog(&url).await;
        let ch = match d.transactions(&account(), from, to, None).await.unwrap() {
            TransactionResult::NeedTan(ch) => ch,
            TransactionResult::Success(_) => panic!("expected a TAN demand"),
        };
        assert_eq!(ch.task_reference.as_str(), "TASKREF1");

        let (_d, resp) = d.into_tan_pending().submit_tan(&ch.task_reference, "1234567").await.unwrap();
        let page = resp.transaction_page();
        assert_eq!(page.booked.as_bytes(), b":20:OLD\r\n");
        assert!(page.touchdown.is_none());

        let sent = seen.lock().unwrap();
        assert!(sent[0].contains("HKKAZ:3:5+") && sent[0].contains("HKTAN:4:6+4+HKKAZ'"), "{}", sent[0]);
        assert!(sent[1].contains("HKTAN:3:6+2++++TASKREF1+N'"), "{}", sent[1]);
        assert!(sent[1].contains("+12345:1234567'"), "TAN must travel in HNSHA: {}", sent[1]);
        assert!(!sent[1].contains("HKKAZ"), "{}", sent[1]);
    }

    #[tokio::test]
    async fn touchdown_after_tan_pages_without_second_tan() {
        let mut first = b"HIRMG:2:2+3060::Teilweise Warnungen'HIRMS:3:2:3+3040::Weitere Daten folgen:TD42'".to_vec();
        first.extend(hikaz(":20:PAGE1\r\n"));
        let mut second = b"HIRMG:2:2+0010::ok'HIRMS:3:2:3+0020::Auftrag ausgefuehrt'".to_vec();
        second.extend(hikaz(":20:PAGE2\r\n"));
        let (url, seen) = bank(vec![reply(TAN_DEMAND), reply(&first), reply(&second)]).await;
        let day = NaiveDate::from_ymd_opt(2025, 6, 1).unwrap();

        let mut d = open_dialog(&url).await;
        let TransactionResult::NeedTan(ch) = d.transactions(&account(), day, day, None).await.unwrap() else {
            panic!("expected a TAN demand")
        };
        let (mut d, resp) = d.into_tan_pending().submit_tan(&ch.task_reference, "1234567").await.unwrap();
        let page = resp.transaction_page();
        assert_eq!(page.booked.as_bytes(), b":20:PAGE1\r\n");
        let td = page.touchdown.expect("touchdown");
        assert_eq!(td.as_str(), "TD42");

        let TransactionResult::Success(page2) = d.transactions(&account(), day, day, Some(&td)).await.unwrap() else {
            panic!("touchdown page must not demand a second TAN")
        };
        assert_eq!(page2.booked.as_bytes(), b":20:PAGE2\r\n");
        let sent = seen.lock().unwrap();
        assert!(sent[2].contains("+TD42'") && sent[2].contains("HKTAN:4:6+4+HKKAZ'"), "{}", sent[2]);
    }
}
