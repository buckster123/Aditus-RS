//! Untrusted-child gate. Feature `jail` is off in the default binary (D13).
//! P-Stdio will call [`spawn_preflight`] before exec; this slice does not spawn.

use crate::error::{AditusError, ErrorCode};
use serde_json::{json, Value};

pub fn feature_compiled() -> bool {
    cfg!(feature = "jail")
}

/// Fail closed: no compiled jail, or Landlock missing/disabled, means we
/// refuse to spawn an untrusted child. Does not apply a ruleset to the caller.
pub fn spawn_preflight() -> Result<(), AditusError> {
    #[cfg(not(feature = "jail"))]
    {
        Err(AditusError::new(
            ErrorCode::NotCompiled,
            "jail feature not compiled",
        ))
    }
    #[cfg(feature = "jail")]
    {
        match aditus_jail::probe() {
            aditus_jail::LandlockStatus::Available { .. }
            | aditus_jail::LandlockStatus::Restricted { .. } => Ok(()),
            aditus_jail::LandlockStatus::Disabled => Err(AditusError::new(
                ErrorCode::JailUnsupported,
                "landlock disabled (ADITUS_LANDLOCK=0)",
            )),
            aditus_jail::LandlockStatus::Unsupported => Err(AditusError::new(
                ErrorCode::JailUnsupported,
                "landlock unsupported",
            )),
            aditus_jail::LandlockStatus::Error(e) => {
                Err(AditusError::new(ErrorCode::JailUnsupported, e))
            }
        }
    }
}

pub fn system_check_fields() -> Value {
    #[cfg(feature = "jail")]
    {
        let r = aditus_jail::report();
        json!({
            "jail_feature": "compiled",
            "landlock": { "status": r.landlock, "abi": r.landlock_abi },
            "bwrap": r.bwrap,
        })
    }
    #[cfg(not(feature = "jail"))]
    {
        json!({
            "jail_feature": "not compiled",
            "landlock": { "status": "not_compiled", "abi": Value::Null },
            "bwrap": "not_compiled",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spawn_preflight_respects_feature() {
        let r = spawn_preflight();
        if feature_compiled() {
            // On CI Linux this is Ok or jail_unsupported — never not_compiled.
            if let Err(e) = r {
                assert_eq!(e.code, ErrorCode::JailUnsupported);
            }
        } else {
            let e = r.unwrap_err();
            assert_eq!(e.code, ErrorCode::NotCompiled);
        }
    }
}
