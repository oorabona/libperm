use std::io;

use libperm::LinkMode;
use napi::bindgen_prelude::{AsyncTask, Env, Result, Task};
use napi_derive::napi;

mod model;

use model::Inspection;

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
