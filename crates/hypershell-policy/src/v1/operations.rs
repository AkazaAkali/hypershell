use super::*;

pub(super) fn list(scope: &Scope<'_>, v: &mut Validator, name: &str) -> Option<Vec<String>> {
    scope
        .has(name)
        .then(|| scope.strings(v, name, nonempty, "expected a nonempty string"))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct CommonOperations {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipc: Option<IpcOperations>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system: Option<SystemOperations>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcOperations {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shm_read: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shm_write: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semaphore_names: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unix_connect_paths: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unix_bind_paths: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemOperations {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sysctl_read: Option<Vec<String>>,
}

impl CommonOperations {
    pub(super) fn read(scope: &Scope<'_>, v: &mut Validator) -> Self {
        fn section<T: serde::de::DeserializeOwned>(
            scope: &Scope<'_>,
            v: &mut Validator,
            key: &str,
        ) -> Option<T> {
            scope
                .table?
                .get(key)?
                .clone()
                .try_into()
                .map_err(|error: toml::de::Error| v.error(key.into(), error.message()))
                .ok()
        }
        Self {
            ipc: section(scope, v, "ipc"),
            system: section(scope, v, "system"),
        }
    }
}

impl PolicyDocumentV1 {
    pub fn unsupported_operation(&self, backend: &str) -> Option<&'static str> {
        if backend == "macos.seatbelt" {
            if self.filesystem.devices_default != DevicesDefault::Deny {
                return Some("filesystem.devices_default");
            }
            if !self.filesystem.devices_allow.is_empty() {
                return Some("filesystem.devices_allow");
            }
        }
        if backend != "linux.process" {
            return None;
        }
        let ipc = self.operations.ipc.iter().flat_map(|ipc| {
            [
                ("ipc.shm_read", &ipc.shm_read),
                ("ipc.shm_write", &ipc.shm_write),
                ("ipc.semaphore_names", &ipc.semaphore_names),
                ("ipc.unix_connect_paths", &ipc.unix_connect_paths),
                ("ipc.unix_bind_paths", &ipc.unix_bind_paths),
            ]
        });
        [("execution.exec_paths", &self.execution.exec_paths)]
            .into_iter()
            .chain(ipc)
            .find_map(|(name, values)| values.is_some().then_some(name))
            .or_else(|| {
                self.operations.system.as_ref()?.sysctl_read.as_ref()?;
                Some("system.sysctl_read")
            })
            .or_else(|| {
                (self.execution.allow_child_processes == Some(false))
                    .then_some("execution.allow_child_processes = false")
            })
    }
}
