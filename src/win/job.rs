//! Job Object limits for the low-privilege runner (`vh-runner`).
//! NOT runtime-tested on Windows. Spec: docs/windows.md C2.

use super::{wide, Result};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::JobObjects::*;

#[derive(Debug, Clone, Copy)]
pub struct JobLimits {
    /// Per-process memory cap in bytes (spec default 512 MiB).
    pub process_memory_bytes: usize,
    /// Whole-job memory cap in bytes (0 = same as per-process).
    pub job_memory_bytes: usize,
    /// Max simultaneously active processes (spec default 8).
    pub active_process_limit: u32,
    /// CPU rate hard cap in percent 1..=100 (spec default 50).
    /// Stored as percent; the API wants hundredths of a percent.
    pub cpu_rate_percent: u32,
    pub kill_on_close: bool,
    pub no_ui: bool,
}

impl Default for JobLimits {
    fn default() -> Self {
        Self {
            process_memory_bytes: 512 * 1024 * 1024,
            job_memory_bytes: 0,
            active_process_limit: 8,
            cpu_rate_percent: 50,
            kill_on_close: true,
            no_ui: true,
        }
    }
}

/// RAII Job Object handle. Dropping it closes the handle, which — with
/// KILL_ON_JOB_CLOSE — terminates every process still in the job. That
/// is the point: no orphaned runner processes after the gateway dies.
pub struct Job {
    handle: HANDLE,
}

impl Job {
    pub fn create(name: Option<&str>, limits: &JobLimits) -> Result<Self> {
        let name_w = name.map(wide);
        let handle = unsafe {
            CreateJobObjectW(
                None,
                name_w.as_ref().map(|w| windows::core::PCWSTR(w.as_ptr()))
                    .unwrap_or(windows::core::PCWSTR::null()),
            )?
        };
        let job = Self { handle };
        job.apply(limits)?;
        Ok(job)
    }

    fn apply(&self, limits: &JobLimits) -> Result<()> {
        let mut flags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        if limits.kill_on_close {
            flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        }
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = flags;
        info.BasicLimitInformation.ActiveProcessLimit = limits.active_process_limit;
        info.ProcessMemoryLimit = limits.process_memory_bytes;
        info.JobMemoryLimit = if limits.job_memory_bytes == 0 {
            limits.process_memory_bytes
        } else {
            limits.job_memory_bytes
        };
        unsafe {
            SetInformationJobObject(
                self.handle,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                core::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )?;
        }
        if limits.no_ui {
            let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
                    | JOB_OBJECT_UILIMIT_READCLIPBOARD
                    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                    | JOB_OBJECT_UILIMIT_GLOBALATOMS
                    | JOB_OBJECT_UILIMIT_DESKTOP
                    | JOB_OBJECT_UILIMIT_EXITWINDOWS,
            };
            unsafe {
                SetInformationJobObject(
                    self.handle,
                    JobObjectBasicUIRestrictions,
                    &ui as *const _ as *const core::ffi::c_void,
                    core::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                )?;
            }
        }
        if limits.cpu_rate_percent > 0 {
            if limits.cpu_rate_percent > 100 {
                return Err(windows::core::Error::from_hresult(
                    windows::core::HRESULT(-2147024809), // E_INVALIDARG
                ));
            }
            let mut cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default();
            cpu.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
                | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
            // CpuRate is in hundredths of a percent: 50% = 5000.
            cpu.Anonymous.CpuRate = limits.cpu_rate_percent * 100;
            unsafe {
                SetInformationJobObject(
                    self.handle,
                    JobObjectCpuRateControlInformation,
                    &cpu as *const _ as *const core::ffi::c_void,
                    core::mem::size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
                )?;
            }
        }
        Ok(())
    }

    /// Assign an already-created (suspended) process to the job. The
    /// caller must create the runner process suspended, assign it, then
    /// resume — otherwise it runs briefly outside the limits.
    pub fn assign(&self, process: HANDLE) -> Result<()> {
        unsafe { AssignProcessToJobObject(self.handle, process) }
    }

    pub fn terminate(&self, exit_code: u32) -> Result<()> {
        unsafe { TerminateJobObject(self.handle, exit_code) }
    }

    pub fn handle(&self) -> HANDLE {
        self.handle
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}
