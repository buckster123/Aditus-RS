//! Trust transition table. Pure. Anything not listed is `illegal_transition`.

use crate::error::{AditusError, ErrorCode};
use crate::types::{ArtifactKind, EntryView, Face, Recommendation, TrustState};

/// Events the table names. Guards live on the variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    IngestStart,
    IngestFail,
    ClassifyFailed,
    LayerADone {
        high: bool,
        prior: Option<TrustState>,
    },
    LayerBDone {
        recommendation: Recommendation,
        prior: Option<TrustState>,
        layer_a_high: bool,
    },
    Allow {
        face: Face,
        force: bool,
        require_layer_b: bool,
        sidecar_present: bool,
        latest_high: bool,
    },
    Enable {
        face: Face,
        secret_required: bool,
        secret_ok: bool,
        /// `pins.pinned_at >= frozen_at` after a clean allowed rescan.
        clean_rescan: bool,
    },
    Disable,
    Deny {
        face: Face,
    },
    Revoke,
    Scan {
        face: Face,
        refresh: bool,
    },
    PinDrift,
    TlsChanged,
    WritesEnable {
        face: Face,
    },
    WritesDisable {
        face: Face,
    },
}

/// Result of a legal transition. Catalog persists these fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    pub trust: TrustState,
    pub enabled: bool,
    pub frozen: bool,
    pub writes_enabled: bool,
    pub freeze_now: bool,
    pub clear_frozen: bool,
    pub enqueue_scan: bool,
    pub prior_trust: Option<TrustState>,
    pub pins_now: bool,
    pub recommendation: Option<Recommendation>,
    pub job_failed: bool,
    pub job_fail_reason: Option<&'static str>,
    pub audit: Option<&'static str>,
}

impl Transition {
    fn from_view(e: &EntryView) -> Self {
        Self {
            trust: e.trust,
            enabled: e.enabled,
            frozen: e.frozen,
            writes_enabled: e.writes_enabled,
            freeze_now: false,
            clear_frozen: false,
            enqueue_scan: false,
            prior_trust: None,
            pins_now: false,
            recommendation: None,
            job_failed: false,
            job_fail_reason: None,
            audit: None,
        }
    }
}

fn err(code: ErrorCode, msg: &str) -> Result<Transition, AditusError> {
    Err(AditusError::new(code, msg))
}

fn illegal(from: TrustState, what: &str) -> Result<Transition, AditusError> {
    err(
        ErrorCode::IllegalTransition,
        &format!("illegal {what} from {}", from.as_str()),
    )
}

/// Apply one table row. The table is the contract.
pub fn apply(e: &EntryView, ev: &Event) -> Result<Transition, AditusError> {
    match ev {
        Event::IngestStart => ingest_start(e),
        Event::IngestFail => ingest_fail(e),
        Event::ClassifyFailed => classify_failed(e),
        Event::LayerADone { high, prior } => layer_a_done(e, *high, *prior),
        Event::LayerBDone {
            recommendation,
            prior,
            layer_a_high,
        } => layer_b_done(e, *recommendation, *prior, *layer_a_high),
        Event::Allow {
            face,
            force,
            require_layer_b,
            sidecar_present,
            latest_high,
        } => allow(
            e,
            *face,
            *force,
            *require_layer_b,
            *sidecar_present,
            *latest_high,
        ),
        Event::Enable {
            face,
            secret_required,
            secret_ok,
            clean_rescan,
        } => enable(e, *face, *secret_required, *secret_ok, *clean_rescan),
        Event::Disable => disable(e),
        Event::Deny { face } => deny(e, *face),
        Event::Revoke => revoke(e),
        Event::Scan { face, refresh } => scan(e, *face, *refresh),
        Event::PinDrift => pin_drift(e),
        Event::TlsChanged => tls_changed(e),
        Event::WritesEnable { face } => writes(e, *face, true),
        Event::WritesDisable { face } => writes(e, *face, false),
    }
}

fn ingest_start(e: &EntryView) -> Result<Transition, AditusError> {
    if e.trust != TrustState::Discovered {
        return illegal(e.trust, "ingest_start");
    }
    let mut t = Transition::from_view(e);
    t.trust = TrustState::Scanning;
    t.audit = Some("ingest_start");
    Ok(t)
}

fn ingest_fail(e: &EntryView) -> Result<Transition, AditusError> {
    if e.trust != TrustState::Scanning {
        return illegal(e.trust, "ingest_fail");
    }
    let mut t = Transition::from_view(e);
    t.trust = TrustState::Quarantined;
    t.enabled = false;
    t.recommendation = Some(Recommendation::Incomplete);
    t.job_failed = true;
    t.job_fail_reason = Some("ingest_fail");
    t.audit = Some("ingest_fail");
    Ok(t)
}

fn classify_failed(e: &EntryView) -> Result<Transition, AditusError> {
    if e.trust != TrustState::Scanning {
        return illegal(e.trust, "classify_failed");
    }
    let mut t = Transition::from_view(e);
    t.trust = TrustState::Quarantined;
    t.enabled = false;
    t.recommendation = Some(Recommendation::Incomplete);
    t.job_failed = true;
    t.job_fail_reason = Some("classify_failed");
    t.audit = Some("classify_failed");
    Ok(t)
}

fn prior_is_first_or_retry(prior: Option<TrustState>) -> bool {
    matches!(
        prior,
        None | Some(TrustState::Caution) | Some(TrustState::Quarantined)
    )
}

fn layer_a_done(
    e: &EntryView,
    high: bool,
    prior: Option<TrustState>,
) -> Result<Transition, AditusError> {
    if e.trust != TrustState::Scanning {
        return illegal(e.trust, "layer_a_done");
    }
    let mut t = Transition::from_view(e);
    if high {
        t.trust = TrustState::Quarantined;
        t.enabled = false;
        t.recommendation = Some(Recommendation::DoNotInstall);
        t.audit = Some("layer_a_high");
        return Ok(t);
    }
    if prior == Some(TrustState::Allowed) {
        t.trust = TrustState::Allowed;
        t.frozen = true;
        t.pins_now = true;
        t.recommendation = Some(Recommendation::Incomplete);
        t.audit = Some("layer_a_clean_allowed");
        return Ok(t);
    }
    if prior_is_first_or_retry(prior) {
        t.trust = TrustState::Caution;
        t.recommendation = Some(Recommendation::Incomplete);
        t.audit = Some("layer_a_clean");
        return Ok(t);
    }
    illegal(e.trust, "layer_a_done prior_trust")
}

fn layer_b_done(
    e: &EntryView,
    rec: Recommendation,
    prior: Option<TrustState>,
    layer_a_high: bool,
) -> Result<Transition, AditusError> {
    if e.trust != TrustState::Scanning {
        return illegal(e.trust, "layer_b_done");
    }
    let mut t = Transition::from_view(e);
    if rec == Recommendation::DoNotInstall || layer_a_high {
        t.trust = TrustState::Quarantined;
        t.enabled = false;
        t.recommendation = Some(Recommendation::DoNotInstall);
        t.audit = Some("layer_b_do_not_install");
        return Ok(t);
    }
    if !matches!(rec, Recommendation::Safe | Recommendation::Caution) {
        return illegal(e.trust, "layer_b_done recommendation");
    }
    t.recommendation = Some(rec);
    if prior == Some(TrustState::Allowed) {
        t.trust = TrustState::Allowed;
        t.frozen = true;
        t.pins_now = true;
        t.audit = Some("layer_b_clean_allowed");
        return Ok(t);
    }
    if prior_is_first_or_retry(prior) {
        t.trust = TrustState::Caution;
        t.audit = Some("layer_b_clean");
        return Ok(t);
    }
    illegal(e.trust, "layer_b_done prior_trust")
}

fn allow(
    e: &EntryView,
    face: Face,
    force: bool,
    require_layer_b: bool,
    sidecar_present: bool,
    latest_high: bool,
) -> Result<Transition, AditusError> {
    if e.trust == TrustState::Revoked {
        return err(ErrorCode::Revoked, "revoked");
    }
    if e.trust == TrustState::Denied {
        return err(ErrorCode::Denied, "denied");
    }
    if !face.is_operator() {
        return err(ErrorCode::CliOnly, "allow is CLI/API only");
    }
    if force {
        if face != Face::Cli {
            return err(ErrorCode::CliOnly, "--force is CLI argv only");
        }
        if e.trust != TrustState::Quarantined {
            return err(
                ErrorCode::TrustNotAllowable,
                "--force is allow+enable from quarantined only",
            );
        }
        let mut t = Transition::from_view(e);
        t.trust = TrustState::Allowed;
        t.enabled = true;
        t.audit = Some("force_allow_enable");
        return Ok(t);
    }
    if e.trust != TrustState::Caution {
        return err(
            ErrorCode::TrustNotAllowable,
            "allow requires trust=caution (quarantined needs --force)",
        );
    }
    if latest_high {
        return err(ErrorCode::TrustNotAllowable, "latest scan is HIGH/CRITICAL");
    }
    if require_layer_b && !sidecar_present {
        return err(
            ErrorCode::IncompleteScan,
            "allow from caution refused: Layer B required and sidecar missing",
        );
    }
    let mut t = Transition::from_view(e);
    t.trust = TrustState::Allowed;
    t.audit = Some("allow");
    Ok(t)
}

fn enable(
    e: &EntryView,
    _face: Face,
    secret_required: bool,
    secret_ok: bool,
    clean_rescan: bool,
) -> Result<Transition, AditusError> {
    if e.trust == TrustState::Revoked {
        return err(ErrorCode::Revoked, "revoked");
    }
    if e.trust == TrustState::Denied {
        return err(ErrorCode::Denied, "denied");
    }
    if e.trust != TrustState::Allowed {
        return err(
            ErrorCode::TrustNotAllowable,
            "enable requires trust=allowed",
        );
    }
    let need_secret = secret_required || e.auth_scheme.requires_secret();
    if need_secret && !secret_ok && !e.auth_configured {
        return err(ErrorCode::SecretMissing, "secret_missing");
    }
    if e.frozen && !clean_rescan {
        return err(
            ErrorCode::PinDrift,
            "frozen: CLI --refresh first, then enable",
        );
    }
    let mut t = Transition::from_view(e);
    t.trust = TrustState::Allowed;
    t.enabled = true;
    if e.frozen && clean_rescan {
        t.frozen = false;
        t.clear_frozen = true;
        t.audit = Some("unfreeze_enable");
    } else {
        t.audit = Some("enable");
    }
    Ok(t)
}

fn disable(e: &EntryView) -> Result<Transition, AditusError> {
    if e.trust == TrustState::Revoked {
        return err(ErrorCode::Revoked, "revoked");
    }
    let mut t = Transition::from_view(e);
    t.enabled = false;
    t.audit = Some("disable");
    Ok(t)
}

fn deny(e: &EntryView, face: Face) -> Result<Transition, AditusError> {
    if face != Face::Cli {
        return err(ErrorCode::CliOnly, "deny is CLI-only");
    }
    if e.trust == TrustState::Revoked {
        return err(ErrorCode::Revoked, "revoked");
    }
    if e.trust == TrustState::Denied {
        return err(ErrorCode::Denied, "denied");
    }
    if !matches!(
        e.trust,
        TrustState::Scanning | TrustState::Caution | TrustState::Quarantined | TrustState::Allowed
    ) {
        return illegal(e.trust, "deny");
    }
    let mut t = Transition::from_view(e);
    t.trust = TrustState::Denied;
    t.enabled = false;
    t.audit = Some("deny");
    Ok(t)
}

fn revoke(e: &EntryView) -> Result<Transition, AditusError> {
    if e.trust == TrustState::Revoked {
        return err(ErrorCode::Revoked, "revoked");
    }
    if !matches!(
        e.trust,
        TrustState::Allowed | TrustState::Caution | TrustState::Quarantined | TrustState::Denied
    ) {
        return illegal(e.trust, "revoke");
    }
    let mut t = Transition::from_view(e);
    t.trust = TrustState::Revoked;
    t.enabled = false;
    t.writes_enabled = false;
    t.audit = Some("revoke");
    Ok(t)
}

fn scan(e: &EntryView, face: Face, refresh: bool) -> Result<Transition, AditusError> {
    if e.trust == TrustState::Revoked {
        return err(ErrorCode::Revoked, "revoked");
    }
    if e.trust == TrustState::Denied {
        return err(ErrorCode::Denied, "denied");
    }
    match e.trust {
        TrustState::Caution | TrustState::Quarantined => {
            let mut t = Transition::from_view(e);
            t.trust = TrustState::Scanning;
            t.enqueue_scan = true;
            t.prior_trust = Some(e.trust);
            t.audit = Some("scan");
            Ok(t)
        }
        TrustState::Allowed if e.enabled && !refresh => err(
            ErrorCode::AlreadyEnabled,
            "already_enabled: CLI --refresh only",
        ),
        TrustState::Allowed if e.enabled && refresh && face == Face::Mcp => err(
            ErrorCode::AlreadyEnabled,
            "already_enabled: CLI --refresh only",
        ),
        TrustState::Allowed if refresh && face != Face::Mcp => {
            let mut t = Transition::from_view(e);
            t.trust = TrustState::Scanning;
            t.enqueue_scan = true;
            t.prior_trust = Some(TrustState::Allowed);
            if e.enabled && !e.frozen {
                t.frozen = true;
                t.freeze_now = true;
            }
            t.audit = Some("scan_refresh");
            Ok(t)
        }
        TrustState::Allowed if !e.enabled => {
            let mut t = Transition::from_view(e);
            t.trust = TrustState::Scanning;
            t.enqueue_scan = true;
            t.prior_trust = Some(TrustState::Allowed);
            t.audit = Some("scan");
            Ok(t)
        }
        TrustState::Discovered | TrustState::Scanning => illegal(e.trust, "scan"),
        _ => illegal(e.trust, "scan"),
    }
}

fn pin_drift(e: &EntryView) -> Result<Transition, AditusError> {
    if e.trust != TrustState::Allowed {
        return illegal(e.trust, "pin_drift");
    }
    let mut t = Transition::from_view(e);
    t.frozen = true;
    t.freeze_now = true;
    t.audit = Some("pin_drift");
    Ok(t)
}

fn tls_changed(e: &EntryView) -> Result<Transition, AditusError> {
    if e.trust != TrustState::Allowed {
        return illegal(e.trust, "tls_changed");
    }
    let mut t = Transition::from_view(e);
    t.audit = Some("tls_changed");
    Ok(t)
}

fn writes(e: &EntryView, face: Face, on: bool) -> Result<Transition, AditusError> {
    if face != Face::Cli {
        return err(ErrorCode::CliOnly, "writes enable/disable is CLI-only");
    }
    if e.trust == TrustState::Revoked {
        return err(ErrorCode::Revoked, "revoked");
    }
    if e.trust != TrustState::Allowed {
        return err(ErrorCode::TrustNotAllowable, "writes require trust=allowed");
    }
    if e.kind != ArtifactKind::Openapi {
        return illegal(e.trust, "writes on non-openapi");
    }
    let mut t = Transition::from_view(e);
    t.writes_enabled = on;
    t.audit = Some(if on {
        "writes_enable"
    } else {
        "writes_disable"
    });
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(trust: TrustState) -> EntryView {
        let mut v = EntryView::fresh(ArtifactKind::HttpMcp);
        v.trust = trust;
        v
    }

    fn skill(trust: TrustState) -> EntryView {
        let mut v = EntryView::fresh(ArtifactKind::Skill);
        v.trust = trust;
        v
    }

    fn oas(trust: TrustState) -> EntryView {
        let mut v = EntryView::fresh(ArtifactKind::Openapi);
        v.trust = trust;
        v
    }

    #[test]
    fn ingest_start_only_from_discovered() {
        let t = apply(&e(TrustState::Discovered), &Event::IngestStart).unwrap();
        assert_eq!(t.trust, TrustState::Scanning);
        assert_eq!(
            apply(&e(TrustState::Caution), &Event::IngestStart)
                .unwrap_err()
                .code,
            ErrorCode::IllegalTransition
        );
    }

    #[test]
    fn ingest_and_classify_fail_quarantine() {
        let t = apply(&e(TrustState::Scanning), &Event::IngestFail).unwrap();
        assert_eq!(t.trust, TrustState::Quarantined);
        assert!(!t.enabled);
        assert_eq!(t.recommendation, Some(Recommendation::Incomplete));
        let t = apply(&e(TrustState::Scanning), &Event::ClassifyFailed).unwrap();
        assert_eq!(t.trust, TrustState::Quarantined);
        assert_eq!(t.job_fail_reason, Some("classify_failed"));
    }

    #[test]
    fn layer_a_high_any_prior_quarantines() {
        for prior in [
            None,
            Some(TrustState::Caution),
            Some(TrustState::Quarantined),
            Some(TrustState::Allowed),
        ] {
            let t = apply(
                &e(TrustState::Scanning),
                &Event::LayerADone { high: true, prior },
            )
            .unwrap();
            assert_eq!(t.trust, TrustState::Quarantined, "prior {prior:?}");
            assert!(!t.enabled);
            assert_eq!(t.recommendation, Some(Recommendation::DoNotInstall));
        }
    }

    #[test]
    fn layer_a_clean_first_or_retry_is_caution() {
        for prior in [
            None,
            Some(TrustState::Caution),
            Some(TrustState::Quarantined),
        ] {
            let t = apply(
                &e(TrustState::Scanning),
                &Event::LayerADone { high: false, prior },
            )
            .unwrap();
            assert_eq!(t.trust, TrustState::Caution);
            assert_eq!(t.recommendation, Some(Recommendation::Incomplete));
            assert!(!t.frozen);
        }
    }

    #[test]
    fn layer_a_clean_allowed_stays_allowed_frozen() {
        let t = apply(
            &e(TrustState::Scanning),
            &Event::LayerADone {
                high: false,
                prior: Some(TrustState::Allowed),
            },
        )
        .unwrap();
        assert_eq!(t.trust, TrustState::Allowed);
        assert!(t.frozen);
        assert!(t.pins_now);
    }

    #[test]
    fn layer_b_do_not_install_quarantines() {
        let t = apply(
            &e(TrustState::Scanning),
            &Event::LayerBDone {
                recommendation: Recommendation::DoNotInstall,
                prior: None,
                layer_a_high: false,
            },
        )
        .unwrap();
        assert_eq!(t.trust, TrustState::Quarantined);
    }

    #[test]
    fn layer_b_safe_still_caution_on_first_scan() {
        let t = apply(
            &e(TrustState::Scanning),
            &Event::LayerBDone {
                recommendation: Recommendation::Safe,
                prior: None,
                layer_a_high: false,
            },
        )
        .unwrap();
        assert_eq!(t.trust, TrustState::Caution);
        assert_eq!(t.recommendation, Some(Recommendation::Safe));
    }

    #[test]
    fn allow_from_caution_cli() {
        let t = apply(
            &e(TrustState::Caution),
            &Event::Allow {
                face: Face::Cli,
                force: false,
                require_layer_b: false,
                sidecar_present: false,
                latest_high: false,
            },
        )
        .unwrap();
        assert_eq!(t.trust, TrustState::Allowed);
        assert!(!t.enabled, "allow does not enable");
    }

    #[test]
    fn allow_mcp_is_cli_only() {
        let err = apply(
            &e(TrustState::Caution),
            &Event::Allow {
                face: Face::Mcp,
                force: false,
                require_layer_b: false,
                sidecar_present: false,
                latest_high: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::CliOnly);
    }

    #[test]
    fn allow_requires_layer_b_when_flag_set() {
        let err = apply(
            &e(TrustState::Caution),
            &Event::Allow {
                face: Face::Cli,
                force: false,
                require_layer_b: true,
                sidecar_present: false,
                latest_high: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::IncompleteScan);
    }

    #[test]
    fn allow_from_quarantined_without_force_fails() {
        let err = apply(
            &e(TrustState::Quarantined),
            &Event::Allow {
                face: Face::Cli,
                force: false,
                require_layer_b: false,
                sidecar_present: true,
                latest_high: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::TrustNotAllowable);
    }

    #[test]
    fn force_allow_enable_from_quarantined_cli() {
        let t = apply(
            &e(TrustState::Quarantined),
            &Event::Allow {
                face: Face::Cli,
                force: true,
                require_layer_b: false,
                sidecar_present: false,
                latest_high: true,
            },
        )
        .unwrap();
        assert_eq!(t.trust, TrustState::Allowed);
        assert!(t.enabled);
        assert_eq!(t.audit, Some("force_allow_enable"));
    }

    #[test]
    fn force_on_api_is_cli_only() {
        let err = apply(
            &e(TrustState::Quarantined),
            &Event::Allow {
                face: Face::Api,
                force: true,
                require_layer_b: false,
                sidecar_present: false,
                latest_high: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::CliOnly);
    }

    #[test]
    fn enable_requires_allowed() {
        for trust in [
            TrustState::Caution,
            TrustState::Quarantined,
            TrustState::Discovered,
            TrustState::Scanning,
        ] {
            let err = apply(
                &e(trust),
                &Event::Enable {
                    face: Face::Mcp,
                    secret_required: false,
                    secret_ok: true,
                    clean_rescan: false,
                },
            )
            .unwrap_err();
            assert_eq!(err.code, ErrorCode::TrustNotAllowable, "{trust:?}");
        }
    }

    #[test]
    fn enable_unfrozen() {
        let mut v = e(TrustState::Allowed);
        v.frozen = false;
        let t = apply(
            &v,
            &Event::Enable {
                face: Face::Mcp,
                secret_required: false,
                secret_ok: true,
                clean_rescan: false,
            },
        )
        .unwrap();
        assert!(t.enabled);
        assert!(!t.frozen);
    }

    #[test]
    fn enable_frozen_without_rescan_is_pin_drift() {
        let mut v = e(TrustState::Allowed);
        v.frozen = true;
        v.clean_rescan = false;
        let err = apply(
            &v,
            &Event::Enable {
                face: Face::Cli,
                secret_required: false,
                secret_ok: true,
                clean_rescan: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::PinDrift);
    }

    #[test]
    fn enable_after_clean_rescan_unfreezes() {
        let mut v = e(TrustState::Allowed);
        v.frozen = true;
        let t = apply(
            &v,
            &Event::Enable {
                face: Face::Cli,
                secret_required: false,
                secret_ok: true,
                clean_rescan: true,
            },
        )
        .unwrap();
        assert!(t.enabled);
        assert!(!t.frozen);
        assert!(t.clear_frozen);
        assert_eq!(t.audit, Some("unfreeze_enable"));
    }

    #[test]
    fn enable_secret_missing() {
        let mut v = e(TrustState::Allowed);
        v.auth_scheme = crate::types::AuthScheme::Bearer;
        v.auth_configured = false;
        let err = apply(
            &v,
            &Event::Enable {
                face: Face::Cli,
                secret_required: true,
                secret_ok: false,
                clean_rescan: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::SecretMissing);
    }

    #[test]
    fn disable_keeps_trust_and_frozen() {
        let mut v = e(TrustState::Allowed);
        v.enabled = true;
        v.frozen = true;
        let t = apply(&v, &Event::Disable).unwrap();
        assert_eq!(t.trust, TrustState::Allowed);
        assert!(!t.enabled);
        assert!(t.frozen);
    }

    #[test]
    fn scan_caution_to_scanning() {
        let t = apply(
            &e(TrustState::Caution),
            &Event::Scan {
                face: Face::Mcp,
                refresh: false,
            },
        )
        .unwrap();
        assert_eq!(t.trust, TrustState::Scanning);
        assert_eq!(t.prior_trust, Some(TrustState::Caution));
        assert!(t.enqueue_scan);
    }

    #[test]
    fn mcp_scan_allowed_enabled_already_enabled() {
        let mut v = e(TrustState::Allowed);
        v.enabled = true;
        let err = apply(
            &v,
            &Event::Scan {
                face: Face::Mcp,
                refresh: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::AlreadyEnabled);
        let err = apply(
            &v,
            &Event::Scan {
                face: Face::Mcp,
                refresh: true,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::AlreadyEnabled);
    }

    #[test]
    fn cli_refresh_allowed_enabled_freezes_and_scans() {
        let mut v = e(TrustState::Allowed);
        v.enabled = true;
        let t = apply(
            &v,
            &Event::Scan {
                face: Face::Cli,
                refresh: true,
            },
        )
        .unwrap();
        assert_eq!(t.trust, TrustState::Scanning);
        assert!(t.frozen);
        assert!(t.freeze_now);
        assert_eq!(t.prior_trust, Some(TrustState::Allowed));
    }

    #[test]
    fn pin_drift_freezes_allowed() {
        let mut v = e(TrustState::Allowed);
        v.enabled = true;
        let t = apply(&v, &Event::PinDrift).unwrap();
        assert_eq!(t.trust, TrustState::Allowed);
        assert!(t.frozen);
        assert!(t.freeze_now);
        assert!(t.enabled);
    }

    #[test]
    fn tls_changed_does_not_freeze() {
        let mut v = e(TrustState::Allowed);
        v.enabled = true;
        let t = apply(&v, &Event::TlsChanged).unwrap();
        assert!(!t.frozen);
        assert!(!t.freeze_now);
        assert_eq!(t.audit, Some("tls_changed"));
    }

    #[test]
    fn writes_cli_openapi_only() {
        let mut v = oas(TrustState::Allowed);
        let t = apply(&v, &Event::WritesEnable { face: Face::Cli }).unwrap();
        assert!(t.writes_enabled);
        v.writes_enabled = true;
        let t = apply(&v, &Event::WritesDisable { face: Face::Cli }).unwrap();
        assert!(!t.writes_enabled);
        let err = apply(
            &oas(TrustState::Allowed),
            &Event::WritesEnable { face: Face::Mcp },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::CliOnly);
        let err = apply(
            &skill(TrustState::Allowed),
            &Event::WritesEnable { face: Face::Cli },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::IllegalTransition);
    }

    #[test]
    fn deny_and_revoke() {
        let t = apply(&e(TrustState::Caution), &Event::Deny { face: Face::Cli }).unwrap();
        assert_eq!(t.trust, TrustState::Denied);
        let t = apply(&e(TrustState::Denied), &Event::Revoke).unwrap();
        assert_eq!(t.trust, TrustState::Revoked);
        assert!(!t.writes_enabled);
        let err = apply(&e(TrustState::Revoked), &Event::Revoke).unwrap_err();
        assert_eq!(err.code, ErrorCode::Revoked);
        let err = apply(
            &e(TrustState::Denied),
            &Event::Scan {
                face: Face::Cli,
                refresh: true,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::Denied);
    }

    #[test]
    fn unfreeze_path_contract() {
        // pin_drift → enable fails → refresh → layer_a clean allowed → enable clears frozen
        let mut v = e(TrustState::Allowed);
        v.enabled = true;
        let t = apply(&v, &Event::PinDrift).unwrap();
        v.frozen = t.frozen;
        assert_eq!(
            apply(
                &v,
                &Event::Enable {
                    face: Face::Cli,
                    secret_required: false,
                    secret_ok: true,
                    clean_rescan: false,
                },
            )
            .unwrap_err()
            .code,
            ErrorCode::PinDrift
        );
        let t = apply(
            &v,
            &Event::Scan {
                face: Face::Cli,
                refresh: true,
            },
        )
        .unwrap();
        assert_eq!(t.trust, TrustState::Scanning);
        let mut scanning = v.clone();
        scanning.trust = TrustState::Scanning;
        scanning.frozen = true;
        let t = apply(
            &scanning,
            &Event::LayerADone {
                high: false,
                prior: Some(TrustState::Allowed),
            },
        )
        .unwrap();
        assert_eq!(t.trust, TrustState::Allowed);
        assert!(t.frozen);
        assert!(t.pins_now);
        let mut after = scanning;
        after.trust = TrustState::Allowed;
        after.frozen = true;
        after.clean_rescan = true;
        let t = apply(
            &after,
            &Event::Enable {
                face: Face::Cli,
                secret_required: false,
                secret_ok: true,
                clean_rescan: true,
            },
        )
        .unwrap();
        assert!(t.enabled);
        assert!(!t.frozen);
        assert!(t.clear_frozen);
    }
}
