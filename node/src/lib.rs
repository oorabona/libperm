use std::io;

use libperm::{LinkMode, WindowsAceKind, WindowsDacl};
use napi::bindgen_prelude::{AsyncTask, Env, Result, Task, Utf16String};
use napi_derive::napi;

mod model;

use model::{Inspection, account_string};

#[napi(object, use_nullable = true)]
pub struct IoFailure {
    pub kind: String,
    pub os_error: Option<i32>,
    pub message: String,
}

impl From<io::Error> for IoFailure {
    fn from(error: io::Error) -> Self {
        Self {
            kind: format!("{:?}", error.kind()),
            os_error: error.raw_os_error(),
            message: error.to_string(),
        }
    }
}

#[napi(discriminant = "status", discriminant_case = "camelCase")]
pub enum NativeInspection {
    Success { value: Inspection },
    Io { error: IoFailure },
}

pub struct InspectTask {
    path: String,
    mode: LinkMode,
}

impl Task for InspectTask {
    type Output = io::Result<libperm::Inspection>;
    type JsValue = NativeInspection;

    fn compute(&mut self) -> Result<Self::Output> {
        Ok(libperm::inspect(&self.path, self.mode))
    }

    fn resolve(&mut self, _: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(match output {
            Ok(value) => NativeInspection::Success {
                value: Inspection::try_from(value)?,
            },
            Err(error) => NativeInspection::Io {
                error: error.into(),
            },
        })
    }
}

#[napi]
pub fn inspect_native(path: String, inspect_link: bool) -> AsyncTask<InspectTask> {
    let mode = if inspect_link {
        LinkMode::InspectLink
    } else {
        LinkMode::FollowTarget
    };
    AsyncTask::new(InspectTask { path, mode })
}

#[napi(string_enum = "lowercase")]
pub enum AccessType {
    Allow,
    Deny,
}

#[napi(object)]
pub struct FilePermission {
    pub domain: Utf16String,
    pub name: Utf16String,
    #[napi(js_name = "access_type")]
    pub access_type: AccessType,
    pub permissions: u8,
    pub sid: String,
}

#[napi(discriminant = "status", discriminant_case = "camelCase")]
pub enum NativeLegacyResult {
    Success { value: Vec<FilePermission> },
    Io { error: IoFailure },
    NoDacl { dacl: String },
    Unsupported,
}

impl NativeLegacyResult {
    fn no_dacl(state: &str) -> Self {
        Self::NoDacl { dacl: state.into() }
    }
}

#[napi]
pub fn get_file_permissions_native(path: String) -> NativeLegacyResult {
    if !cfg!(windows) {
        return NativeLegacyResult::Unsupported;
    }

    match libperm::inspect(path, LinkMode::FollowTarget) {
        Ok(libperm::Inspection::Windows(value)) => legacy_permissions(value.dacl),
        Ok(_) => NativeLegacyResult::Unsupported,
        Err(error) => NativeLegacyResult::Io {
            error: error.into(),
        },
    }
}

fn legacy_permissions(dacl: WindowsDacl) -> NativeLegacyResult {
    let entries = match dacl {
        WindowsDacl::Entries(entries) if !entries.is_empty() => entries,
        WindowsDacl::Entries(_) => return NativeLegacyResult::no_dacl("entries"),
        WindowsDacl::Absent => return NativeLegacyResult::no_dacl("absent"),
        WindowsDacl::Null => return NativeLegacyResult::no_dacl("null"),
        _ => return NativeLegacyResult::no_dacl("unavailable"),
    };

    let value = entries
        .into_iter()
        .rev()
        .filter_map(|entry| {
            let (access_type, mask, trustee) = match entry.kind {
                WindowsAceKind::Allow { mask, trustee } => (AccessType::Allow, mask, trustee),
                WindowsAceKind::Deny { mask, trustee } => (AccessType::Deny, mask, trustee),
                _ => return None,
            };
            let account = trustee.account?;
            let permissions = legacy_mask(mask, &access_type);
            Some(FilePermission {
                domain: account_string(account.domain),
                name: account_string(account.name),
                access_type,
                permissions,
                sid: trustee.sid,
            })
        })
        .collect();
    NativeLegacyResult::Success { value }
}

fn legacy_mask(mask: u32, access_type: &AccessType) -> u8 {
    const GROUPS: [u32; 3] = [0x81, 0x116, 0x21];
    let mut permissions = 0;
    for group in GROUPS {
        let matches = match access_type {
            AccessType::Allow => mask & group == group,
            AccessType::Deny => mask & group != 0,
        };
        if matches {
            permissions |= group;
        }
    }
    // The historical result stores the union in a single byte.
    permissions.to_le_bytes()[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_masks_keep_allow_deny_asymmetry_and_narrow_to_a_byte() {
        assert_eq!(legacy_mask(0x117, &AccessType::Allow), 22);
        assert_eq!(legacy_mask(0x81, &AccessType::Deny), 161);
        assert_eq!(legacy_mask(0x1, &AccessType::Allow), 0);
        assert_eq!(legacy_mask(0x8000_0000, &AccessType::Allow), 0);
    }

    #[test]
    fn filtering_an_opaque_ace_can_leave_a_successful_empty_projection() {
        let dacl = WindowsDacl::Entries(vec![libperm::WindowsAce {
            flags: 0,
            kind: WindowsAceKind::Other {
                ace_type: 9,
                payload: vec![0, 0xff],
            },
        }]);
        assert!(
            matches!(legacy_permissions(dacl), NativeLegacyResult::Success { value } if value.is_empty())
        );
    }
}
