use std::ffi::{c_void, OsStr, OsString};
use std::fmt;
use std::future::Future;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl,
    ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, Service,
    ServiceStartType, ServiceState as NativeServiceState, ServiceStatus,
    ServiceType, ServiceConfig,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult,
};
use windows_service::service_manager::{
    ServiceManager, ServiceManagerAccess,
};
use windows_service::{service_dispatcher, Error as WindowsServiceError};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, QueryServiceConfig2W, SC_ACTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
    SERVICE_FAILURE_ACTIONSW, SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_NO_CHANGE,
};

pub use windows_service::define_windows_service;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceError(String);

impl ServiceError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ServiceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ServiceError {}

impl From<WindowsServiceError> for ServiceError {
    fn from(error: WindowsServiceError) -> Self {
        Self(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, ServiceError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartMode {
    Automatic,
    Manual,
}

impl StartMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "auto" | "automatic" => Ok(Self::Automatic),
            "manual" | "demand" => Ok(Self::Manual),
            _ => Err(ServiceError::new(format!(
                "invalid service start mode {value:?}; expected auto or manual"
            ))),
        }
    }

    fn native(self) -> ServiceStartType {
        match self {
            Self::Automatic => ServiceStartType::AutoStart,
            Self::Manual => ServiceStartType::OnDemand,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceState {
    Stopped,
    StartPending,
    StopPending,
    Running,
    ContinuePending,
    PausePending,
    Paused,
}

impl ServiceState {
    fn from_native(state: NativeServiceState) -> Self {
        match state {
            NativeServiceState::Stopped => Self::Stopped,
            NativeServiceState::StartPending => Self::StartPending,
            NativeServiceState::StopPending => Self::StopPending,
            NativeServiceState::Running => Self::Running,
            NativeServiceState::ContinuePending => Self::ContinuePending,
            NativeServiceState::PausePending => Self::PausePending,
            NativeServiceState::Paused => Self::Paused,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::StartPending => "start-pending",
            Self::StopPending => "stop-pending",
            Self::Running => "running",
            Self::ContinuePending => "continue-pending",
            Self::PausePending => "pause-pending",
            Self::Paused => "paused",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceStatusInfo {
    pub state: ServiceState,
    pub process_id: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct InstallRequest {
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub executable: PathBuf,
    pub arguments: Vec<OsString>,
    pub start: StartMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallOutcome {
    Installed,
    ReplacedStopped,
    ReplacedRunning,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FailureAction {
    action_type: i32,
    delay_secs: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FailurePolicy {
    reset_period_secs: u32,
    reboot_message: Option<Vec<u16>>,
    command: Option<Vec<u16>>,
    actions: Vec<FailureAction>,
    actions_on_non_crash_failures: bool,
}

pub fn validate_service_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 {
        return Err(ServiceError::new(
            "service name must be 1..=128 characters",
        ));
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(ServiceError::new(
            "service name may only contain ASCII letters, digits, '-', '_' and '.'",
        ));
    }
    Ok(())
}

fn validate_install_request(request: &InstallRequest) -> Result<()> {
    validate_service_name(&request.name)?;
    if request.display_name.trim().is_empty() {
        return Err(ServiceError::new("display name must not be empty"));
    }
    if !request.executable.is_file() {
        return Err(ServiceError::new(format!(
            "service executable does not exist: {}",
            request.executable.display()
        )));
    }
    Ok(())
}

fn service_info(request: &InstallRequest) -> ServiceInfo {
    ServiceInfo {
        name: OsString::from(&request.name),
        display_name: OsString::from(&request.display_name),
        service_type: ServiceType::OWN_PROCESS,
        start_type: request.start.native(),
        error_control: ServiceErrorControl::Normal,
        executable_path: request.executable.clone(),
        launch_arguments: request.arguments.clone(),
        dependencies: Vec::new(),
        account_name: None,
        account_password: None,
    }
}

pub fn install(request: &InstallRequest) -> Result<()> {
    validate_install_request(request)?;
    let manager = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let service = manager
        .create_service(
            &service_info(request),
            ServiceAccess::CHANGE_CONFIG
                | ServiceAccess::QUERY_STATUS
                | ServiceAccess::DELETE,
        )
        .map_err(|error| windows_error("create service", error))?;
    configure_new_service(&service, request)
}

pub fn install_or_replace(
    request: &InstallRequest,
    timeout: Duration,
    preserve_existing_start: bool,
    preserve_existing_display_name: bool,
) -> Result<InstallOutcome> {
    validate_install_request(request)?;
    let manager = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let access = ServiceAccess::CHANGE_CONFIG
        | ServiceAccess::QUERY_CONFIG
        | ServiceAccess::QUERY_STATUS
        | ServiceAccess::STOP
        | ServiceAccess::START
        | ServiceAccess::DELETE;
    let service = match manager.create_service(&service_info(request), access) {
        Ok(service) => {
            configure_new_service(&service, request)?;
            return Ok(InstallOutcome::Installed);
        }
        Err(error) if service_already_exists(&error) => manager
            .open_service(&request.name, access)
            .map_err(|error| windows_error("open service for replacement", error))?,
        Err(error) => return Err(windows_error("create service", error)),
    };
    replace_service(
        &service,
        request,
        timeout,
        preserve_existing_start,
        preserve_existing_display_name,
    )
}

fn replace_service(
    service: &Service,
    request: &InstallRequest,
    timeout: Duration,
    preserve_existing_start: bool,
    preserve_existing_display_name: bool,
) -> Result<InstallOutcome> {
    let previous_config = service
        .query_config()
        .map_err(|error| windows_error("query existing service configuration", error))?;
    let previous_failure_policy = query_failure_policy(service)?;
    let previous_status = query_status(service)?;
    let should_restart = replacement_should_restart(previous_status.current_state);
    if previous_status.current_state != NativeServiceState::Stopped {
        stop_opened(service, &previous_status, timeout)?;
    }
    if let Err(error) = clear_failure_policy(service) {
        return Err(rollback_replacement(
            service,
            &previous_config,
            &previous_failure_policy,
            timeout,
            error,
            should_restart,
        ));
    }

    let mut updated = service_info(request);
    updated.dependencies = previous_config.dependencies.clone();
    updated.error_control = previous_config.error_control;
    if preserve_existing_start {
        updated.start_type = previous_config.start_type;
    }
    if preserve_existing_display_name {
        updated.display_name = previous_config.display_name.clone();
    }
    updated.account_name = None;
    updated.account_password = None;
    if let Err(error) = service.change_config(&updated) {
        let error = windows_error("replace service configuration", error);
        return Err(rollback_replacement(
            service,
            &previous_config,
            &previous_failure_policy,
            timeout,
            error,
            should_restart,
        ));
    }
    if !should_restart {
        if let Err(error) = configure_restart(service) {
            return Err(rollback_replacement(
                service,
                &previous_config,
                &previous_failure_policy,
                timeout,
                error,
                false,
            ));
        }
        return Ok(InstallOutcome::ReplacedStopped);
    }

    let deadline = Instant::now() + timeout;
    let started = start_opened(service, deadline)
        .and_then(|()| wait_for_stable_running(service, Duration::from_secs(3)));
    if let Err(error) = started {
        return Err(rollback_replacement(
            service,
            &previous_config,
            &previous_failure_policy,
            timeout,
            error,
            true,
        ));
    }
    if let Err(error) = configure_restart(service) {
        return Err(rollback_replacement(
            service,
            &previous_config,
            &previous_failure_policy,
            timeout,
            error,
            true,
        ));
    }
    Ok(InstallOutcome::ReplacedRunning)
}

fn configure_new_service(service: &Service, request: &InstallRequest) -> Result<()> {
    let configured = (|| {
        service
            .set_description(&request.description)
            .map_err(|error| windows_error("set service description", error))?;
        configure_restart(service)
    })();
    if let Err(error) = configured {
        if let Err(cleanup) = service.delete() {
            return Err(ServiceError::new(format!(
                "{error}; rollback failed: {}",
                windows_error("delete service", cleanup)
            )));
        }
        return Err(error);
    }
    Ok(())
}

fn service_already_exists(error: &WindowsServiceError) -> bool {
    matches!(
        error,
        WindowsServiceError::Winapi(io_error)
            if io_error.raw_os_error() == Some(1073)
    )
}

fn replacement_should_restart(state: NativeServiceState) -> bool {
    matches!(
        state,
        NativeServiceState::Running
            | NativeServiceState::Paused
            | NativeServiceState::PausePending
            | NativeServiceState::ContinuePending
            | NativeServiceState::StartPending
    )
}

fn query_failure_policy(service: &Service) -> Result<FailurePolicy> {
    let mut needed = 0u32;
    let queried = unsafe {
        QueryServiceConfig2W(
            service.raw_handle(),
            SERVICE_CONFIG_FAILURE_ACTIONS,
            ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if queried == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(122) {
            return Err(ServiceError::new(format!(
                "query service failure actions failed: {error}"
            )));
        }
    }
    if needed == 0 {
        return Err(ServiceError::new(
            "query service failure actions returned an empty buffer size",
        ));
    }
    let word_size = std::mem::size_of::<usize>();
    let word_count = (needed as usize).div_ceil(word_size);
    let byte_count = word_count
        .checked_mul(word_size)
        .ok_or_else(|| ServiceError::new("service failure action buffer size overflow"))?;
    let mut buffer = vec![0usize; word_count];
    let queried = unsafe {
        QueryServiceConfig2W(
            service.raw_handle(),
            SERVICE_CONFIG_FAILURE_ACTIONS,
            buffer.as_mut_ptr().cast::<u8>(),
            u32::try_from(byte_count)
                .map_err(|_| ServiceError::new("service failure action buffer is too large"))?,
            &mut needed,
        )
    };
    if queried == 0 {
        return Err(ServiceError::new(format!(
            "query service failure actions failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let start = buffer.as_ptr() as usize;
    let end = start
        .checked_add(byte_count)
        .ok_or_else(|| ServiceError::new("service failure action buffer address overflow"))?;
    let raw = unsafe {
        buffer
            .as_ptr()
            .cast::<SERVICE_FAILURE_ACTIONSW>()
            .read_unaligned()
    };
    let actions = failure_actions_from_raw(raw.cActions, raw.lpsaActions, start, end)?;
    let reboot_message = wide_string_from_buffer(raw.lpRebootMsg, start, end)?;
    let command = wide_string_from_buffer(raw.lpCommand, start, end)?;
    let actions_on_non_crash_failures = query_failure_flag(service)?;
    Ok(FailurePolicy {
        reset_period_secs: raw.dwResetPeriod,
        reboot_message,
        command,
        actions,
        actions_on_non_crash_failures,
    })
}

fn query_failure_flag(service: &Service) -> Result<bool> {
    let mut flag = SERVICE_FAILURE_ACTIONS_FLAG::default();
    let mut needed = 0u32;
    let queried = unsafe {
        QueryServiceConfig2W(
            service.raw_handle(),
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            (&mut flag as *mut SERVICE_FAILURE_ACTIONS_FLAG).cast::<u8>(),
            std::mem::size_of::<SERVICE_FAILURE_ACTIONS_FLAG>() as u32,
            &mut needed,
        )
    };
    if queried == 0 {
        return Err(ServiceError::new(format!(
            "query service failure action flag failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(flag.fFailureActionsOnNonCrashFailures != 0)
}

fn failure_actions_from_raw(
    count: u32,
    pointer: *const SC_ACTION,
    buffer_start: usize,
    buffer_end: usize,
) -> Result<Vec<FailureAction>> {
    if count == 0 || pointer.is_null() {
        return Ok(Vec::new());
    }
    let address = pointer as usize;
    if address < buffer_start
        || address % std::mem::align_of::<SC_ACTION>() != 0
        || address > buffer_end
    {
        return Err(ServiceError::new(
            "service failure action array is outside the SCM buffer",
        ));
    }
    let byte_count = (count as usize)
        .checked_mul(std::mem::size_of::<SC_ACTION>())
        .ok_or_else(|| ServiceError::new("service failure action count overflow"))?;
    if byte_count > buffer_end - address {
        return Err(ServiceError::new(
            "service failure action array exceeds the SCM buffer",
        ));
    }
    let raw = unsafe { slice::from_raw_parts(pointer, count as usize) };
    Ok(raw
        .iter()
        .map(|action| FailureAction {
            action_type: action.Type,
            delay_secs: action.Delay,
        })
        .collect())
}

fn wide_string_from_buffer(
    pointer: *const u16,
    buffer_start: usize,
    buffer_end: usize,
) -> Result<Option<Vec<u16>>> {
    if pointer.is_null() {
        return Ok(None);
    }
    let address = pointer as usize;
    if address < buffer_start
        || address % std::mem::align_of::<u16>() != 0
        || address >= buffer_end
    {
        return Err(ServiceError::new(
            "service failure action string is outside the SCM buffer",
        ));
    }
    let words = (buffer_end - address) / std::mem::size_of::<u16>();
    let raw = unsafe { slice::from_raw_parts(pointer, words) };
    let length = raw.iter().position(|word| *word == 0).ok_or_else(|| {
        ServiceError::new("service failure action string is not NUL-terminated")
    })?;
    Ok(Some(raw[..length].to_vec()))
}

fn clear_failure_policy(service: &Service) -> Result<()> {
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::Never,
            reboot_msg: Some(OsString::new()),
            command: Some(OsString::new()),
            actions: None,
        })
        .map_err(|error| windows_error("clear restart policy", error))?;
    service
        .set_failure_actions_on_non_crash_failures(false)
        .map_err(|error| windows_error("disable restart policy", error))
}

fn restore_failure_policy(service: &Service, policy: &FailurePolicy) -> Result<()> {
    let mut reboot_message = policy
        .reboot_message
        .as_ref()
        .map(|value| value.iter().copied().chain(Some(0)).collect::<Vec<u16>>());
    let mut command = policy
        .command
        .as_ref()
        .map(|value| value.iter().copied().chain(Some(0)).collect::<Vec<u16>>());
    let mut actions = policy
        .actions
        .iter()
        .map(|action| SC_ACTION {
            Type: action.action_type,
            Delay: action.delay_secs,
        })
        .collect::<Vec<_>>();
    let raw = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: policy.reset_period_secs,
        lpRebootMsg: reboot_message
            .as_mut()
            .map_or(ptr::null_mut(), |value| value.as_mut_ptr()),
        lpCommand: command
            .as_mut()
            .map_or(ptr::null_mut(), |value| value.as_mut_ptr()),
        cActions: u32::try_from(actions.len())
            .map_err(|_| ServiceError::new("service failure action count is too large"))?,
        lpsaActions: if actions.is_empty() {
            ptr::null_mut()
        } else {
            actions.as_mut_ptr()
        },
    };
    let restored = unsafe {
        ChangeServiceConfig2W(
            service.raw_handle(),
            SERVICE_CONFIG_FAILURE_ACTIONS,
            (&raw as *const SERVICE_FAILURE_ACTIONSW).cast::<c_void>(),
        )
    };
    if restored == 0 {
        return Err(ServiceError::new(format!(
            "restore service failure actions failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let flag = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: if policy.actions_on_non_crash_failures {
            1
        } else {
            0
        },
    };
    let restored = unsafe {
        ChangeServiceConfig2W(
            service.raw_handle(),
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            (&flag as *const SERVICE_FAILURE_ACTIONS_FLAG).cast::<c_void>(),
        )
    };
    if restored == 0 {
        return Err(ServiceError::new(format!(
            "restore service failure action flag failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn rollback_replacement(
    service: &Service,
    previous: &ServiceConfig,
    previous_failure_policy: &FailurePolicy,
    timeout: Duration,
    original: ServiceError,
    restart: bool,
) -> ServiceError {
    let mut errors = vec![format!("{original}")];
    let confirmed_stopped = match query_status(service) {
        Ok(status) if status.current_state != NativeServiceState::Stopped => {
            if let Err(error) = stop_opened(service, &status, timeout) {
                errors.push(format!("cannot stop failed replacement: {error}"));
                false
            } else {
                true
            }
        }
        Ok(_) => true,
        Err(error) => {
            errors.push(format!("cannot query failed replacement: {error}"));
            false
        }
    };
    if !confirmed_stopped {
        errors.push("previous service was not restarted because replacement state is uncertain".to_string());
        return ServiceError::new(errors.join("; "));
    }
    if let Err(error) = restore_service_config(service, previous) {
        errors.push(format!("cannot restore previous service configuration: {error}"));
        errors.push("previous service was not restarted".to_string());
        return ServiceError::new(errors.join("; "));
    }
    if let Err(error) = restore_failure_policy(service, previous_failure_policy) {
        errors.push(format!("cannot restore previous failure policy: {error}"));
    }
    if !restart {
        errors.push("previous service configuration restored; service remains stopped".to_string());
        return ServiceError::new(errors.join("; "));
    }
    match start_opened(service, Instant::now() + timeout)
        .and_then(|()| wait_for_stable_running(service, Duration::from_secs(3)))
    {
        Ok(()) => errors.push("previous service restored and restarted".to_string()),
        Err(error) => errors.push(format!("previous service failed to restart: {error}")),
    }
    ServiceError::new(errors.join("; "))
}

fn restore_service_config(
    service: &Service,
    previous: &ServiceConfig,
) -> Result<()> {
    let launch_command: Vec<u16> = previous
        .executable_path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let display_name: Vec<u16> = previous
        .display_name
        .encode_wide()
        .chain(Some(0))
        .collect();
    let success = unsafe {
        ChangeServiceConfigW(
            service.raw_handle(),
            SERVICE_NO_CHANGE,
            previous.start_type.to_raw(),
            previous.error_control.to_raw(),
            launch_command.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            display_name.as_ptr(),
        )
    };
    if success == 0 {
        Err(ServiceError::new(format!(
            "restore service launch command failed: {}",
            std::io::Error::last_os_error()
        )))
    } else {
        Ok(())
    }
}

fn configure_restart(service: &windows_service::service::Service) -> Result<()> {
    let actions = vec![
        ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(5),
        },
        ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(15),
        },
        ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(60),
        },
    ];
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(
                Duration::from_secs(24 * 60 * 60),
            ),
            reboot_msg: None,
            command: None,
            actions: Some(actions),
        })
        .map_err(|error| windows_error("set restart policy", error))?;
    service
        .set_failure_actions_on_non_crash_failures(true)
        .map_err(|error| windows_error("enable restart policy", error))?;
    Ok(())
}

pub fn uninstall(name: &str, timeout: Duration) -> Result<()> {
    validate_service_name(name)?;
    let manager = manager(ServiceManagerAccess::CONNECT)?;
    let access = ServiceAccess::QUERY_STATUS
        | ServiceAccess::STOP
        | ServiceAccess::DELETE;
    let service = manager
        .open_service(name, access)
        .map_err(|error| windows_error("open service", error))?;
    let status = query_status(&service)?;
    if status.current_state != NativeServiceState::Stopped {
        stop_opened(&service, &status, timeout)?;
    }
    service
        .delete()
        .map_err(|error| windows_error("delete service", error))?;
    Ok(())
}

pub fn start(name: &str, timeout: Duration) -> Result<()> {
    validate_service_name(name)?;
    let manager = manager(ServiceManagerAccess::CONNECT)?;
    let service = manager
        .open_service(
            name,
            ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|error| windows_error("open service", error))?;
    start_opened(&service, Instant::now() + timeout)
}

fn start_opened(service: &Service, deadline: Instant) -> Result<()> {
    loop {
        let current = query_status(service)?;
        match current.current_state {
            NativeServiceState::Running => return Ok(()),
            NativeServiceState::Stopped => break,
            NativeServiceState::StopPending => {
                ensure_time(deadline, "waiting for service to stop")?;
                std::thread::sleep(Duration::from_millis(100));
            }
            NativeServiceState::StartPending => {
                return wait_for_started(service, deadline);
            }
            _ => return Err(ServiceError::new("service cannot be started from its current state")),
        }
    }
    service
        .start::<&str>(&[])
        .map_err(|error| windows_error("start service", error))?;
    wait_for_started(service, deadline)
}

fn wait_for_stable_running(service: &Service, duration: Duration) -> Result<()> {
    let deadline = Instant::now() + duration;
    loop {
        let status = query_status(service)?;
        if status.current_state != NativeServiceState::Running {
            return Err(ServiceError::new(format!(
                "service left the running state: {}",
                ServiceState::from_native(status.current_state).as_str()
            )));
        }
        if Instant::now() >= deadline {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn stop(name: &str, timeout: Duration) -> Result<()> {
    validate_service_name(name)?;
    let manager = manager(ServiceManagerAccess::CONNECT)?;
    let service = manager
        .open_service(
            name,
            ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|error| windows_error("open service", error))?;
    let status = query_status(&service)?;
    stop_opened(&service, &status, timeout)
}

fn stop_opened(
    service: &windows_service::service::Service,
    initial: &ServiceStatus,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut status = initial.clone();
    loop {
        match status.current_state {
            NativeServiceState::Stopped => return Ok(()),
            NativeServiceState::StopPending => {
                ensure_time(deadline, "waiting for service to stop")?;
                std::thread::sleep(Duration::from_millis(100));
                status = query_status(service)?;
            }
            NativeServiceState::StartPending => {
                ensure_time(deadline, "waiting for service startup before stopping")?;
                std::thread::sleep(Duration::from_millis(100));
                status = query_status(service)?;
            }
            NativeServiceState::Running
            | NativeServiceState::Paused
            | NativeServiceState::PausePending
            | NativeServiceState::ContinuePending => {
                status = service
                    .stop()
                    .map_err(|error| windows_error("stop service", error))?;
            }
        }
    }
}

pub fn status(name: &str) -> Result<ServiceStatusInfo> {
    validate_service_name(name)?;
    let manager = manager(ServiceManagerAccess::CONNECT)?;
    let service = manager
        .open_service(name, ServiceAccess::QUERY_STATUS)
        .map_err(|error| windows_error("open service", error))?;
    let status = query_status(&service)?;
    Ok(ServiceStatusInfo {
        state: ServiceState::from_native(status.current_state),
        process_id: status.process_id,
    })
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, access)
        .map_err(|error| windows_error("open service manager", error))
}

fn query_status(service: &windows_service::service::Service) -> Result<ServiceStatus> {
    service
        .query_status()
        .map_err(|error| windows_error("query service status", error))
}

fn wait_for_started(service: &windows_service::service::Service, deadline: Instant) -> Result<()> {
    loop {
        let status = query_status(service)?;
        match status.current_state {
            NativeServiceState::Running => return Ok(()),
            NativeServiceState::StartPending => {
                ensure_time(deadline, "waiting for service to start")?;
                std::thread::sleep(Duration::from_millis(100));
            }
            NativeServiceState::Stopped => {
                return Err(ServiceError::new(format!(
                    "service stopped while starting ({:?})",
                    status.exit_code
                )));
            }
            state => {
                return Err(ServiceError::new(format!(
                    "service entered an unexpected state while starting: {}",
                    ServiceState::from_native(state).as_str()
                )));
            }
        }
    }
}

fn ensure_time(deadline: Instant, activity: &str) -> Result<()> {
    if Instant::now() >= deadline {
        Err(ServiceError::new(format!(
            "timed out while {activity}"
        )))
    } else {
        Ok(())
    }
}

fn windows_error(operation: &str, error: WindowsServiceError) -> ServiceError {
    let detail = match &error {
        WindowsServiceError::Winapi(io_error)
            if io_error.raw_os_error() == Some(5) =>
        {
            format!("{io_error}; administrator privileges are required")
        }
        WindowsServiceError::Winapi(io_error) => io_error.to_string(),
        _ => error.to_string(),
    };
    ServiceError::new(format!("{operation} failed: {detail}"))
}

#[derive(Clone, Debug)]
pub struct ServiceStop {
    requested: Arc<AtomicBool>,
}

impl ServiceStop {
    pub fn is_requested(&self) -> bool {
        self.requested.load(Ordering::SeqCst)
    }

    pub async fn requested(&self) {
        while !self.is_requested() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// 在当前 SCM 服务线程中运行一个异步数据面，直到数据面完成或收到停止控制。
pub fn run_service<F, Fut>(service_name: &str, work: F) -> Result<()>
where
    F: FnOnce(ServiceStop) -> Fut,
    Fut: Future<Output = std::result::Result<(), String>>,
{
    validate_service_name(service_name)?;
    let requested = Arc::new(AtomicBool::new(false));
    let handler_requested = Arc::clone(&requested);
    let status_handle = service_control_handler::register(
        service_name,
        move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                handler_requested.store(true, Ordering::SeqCst);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        },
    )
    .map_err(|error| windows_error("register control handler", error))?;
    set_status(
        &status_handle,
        NativeServiceState::StartPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::NO_ERROR,
        10,
    )?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("bincore-service")
        .build()
        .map_err(|error| {
            let _ = set_status(
                &status_handle,
                NativeServiceState::Stopped,
                ServiceControlAccept::empty(),
                ServiceExitCode::ServiceSpecific(1),
                0,
            );
            ServiceError::new(format!("cannot create service runtime: {error}"))
        })?;
    set_status(
        &status_handle,
        NativeServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ServiceExitCode::NO_ERROR,
        0,
    )?;

    let stop = ServiceStop {
        requested: Arc::clone(&requested),
    };
    let outcome = runtime.block_on(async move {
        let work = work(stop.clone());
        tokio::pin!(work);
        tokio::select! {
            biased;
            result = &mut work => Some(result),
            _ = stop.requested() => None,
        }
    });
    drop(runtime);

    let exit_code = match outcome {
        None => ServiceExitCode::NO_ERROR,
        Some(Ok(())) => ServiceExitCode::NO_ERROR,
        Some(Err(message)) => {
            eprintln!("bincore service stopped with error: {message}");
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    set_status(
        &status_handle,
        NativeServiceState::StopPending,
        ServiceControlAccept::empty(),
        exit_code,
        10,
    )?;
    set_status(
        &status_handle,
        NativeServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit_code,
        0,
    )
}

fn set_status(
    handle: &service_control_handler::ServiceStatusHandle,
    state: NativeServiceState,
    controls_accepted: ServiceControlAccept,
    exit_code: ServiceExitCode,
    wait_secs: u64,
) -> Result<()> {
    let pending = matches!(
        state,
        NativeServiceState::StartPending | NativeServiceState::StopPending
    );
    handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted,
            exit_code,
            checkpoint: u32::from(pending),
            wait_hint: if pending {
                Duration::from_secs(wait_secs)
            } else {
                Duration::ZERO
            },
            process_id: None,
        })
        .map_err(|error| windows_error("update service status", error))
}

pub fn start_dispatcher(
    service_name: &str,
    service_main: extern "system" fn(u32, *mut *mut u16),
) -> Result<()> {
    validate_service_name(service_name)?;
    service_dispatcher::start(OsStr::new(service_name), service_main)
        .map_err(|error| windows_error("start service dispatcher", error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_names_are_strictly_validated() {
        assert!(validate_service_name("BinCore").is_ok());
        assert!(validate_service_name("BinCore-D").is_ok());
        for invalid in ["", "Bin Core", r"Bin\Core", "a/b", &"x".repeat(129)] {
            assert!(validate_service_name(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn replacement_restart_intent_preserves_active_and_pending_start() {
        for state in [
            NativeServiceState::Running,
            NativeServiceState::Paused,
            NativeServiceState::PausePending,
            NativeServiceState::ContinuePending,
            NativeServiceState::StartPending,
        ] {
            assert!(replacement_should_restart(state), "{state:?}");
        }
        for state in [NativeServiceState::Stopped, NativeServiceState::StopPending] {
            assert!(!replacement_should_restart(state), "{state:?}");
        }
    }

    #[test]
    fn failure_action_snapshot_is_bounds_checked() {
        let actions = [
            SC_ACTION {
                Type: 1,
                Delay: 5_000,
            },
            SC_ACTION {
                Type: 3,
                Delay: 15_000,
            },
        ];
        let start = actions.as_ptr() as usize;
        let end = start + std::mem::size_of_val(&actions);
        let parsed = failure_actions_from_raw(actions.len() as u32, actions.as_ptr(), start, end)
            .expect("aligned actions should parse");
        assert_eq!(
            parsed,
            vec![
                FailureAction {
                    action_type: 1,
                    delay_secs: 5_000,
                },
                FailureAction {
                    action_type: 3,
                    delay_secs: 15_000,
                },
            ]
        );
        assert!(failure_actions_from_raw(2, actions.as_ptr(), start + 1, end).is_err());
        assert!(failure_actions_from_raw(3, actions.as_ptr(), start, end).is_err());
    }

    #[test]
    fn failure_action_strings_require_a_terminator_inside_the_buffer() {
        let terminated = [b'B' as u16, b'i' as u16, b'n' as u16, 0];
        let start = terminated.as_ptr() as usize;
        let end = start + std::mem::size_of_val(&terminated);
        assert_eq!(
            wide_string_from_buffer(terminated.as_ptr(), start, end).expect("valid string"),
            Some(vec![b'B' as u16, b'i' as u16, b'n' as u16])
        );
        assert_eq!(
            wide_string_from_buffer(ptr::null(), start, end).expect("null is absent"),
            None
        );
        let unterminated = [b'x' as u16, b'y' as u16];
        let unterminated_start = unterminated.as_ptr() as usize;
        assert!(wide_string_from_buffer(
            unterminated.as_ptr(),
            unterminated_start,
            unterminated_start + std::mem::size_of_val(&unterminated),
        )
        .is_err());
    }

    #[test]
    fn start_modes_accept_common_spellings() {
        assert_eq!(StartMode::parse("AUTO").unwrap(), StartMode::Automatic);
        assert_eq!(StartMode::parse("demand").unwrap(), StartMode::Manual);
        assert!(StartMode::parse("disabled").is_err());
    }

    #[test]
    fn service_exists_error_is_recognized_by_win32_code() {
        let existing = WindowsServiceError::Winapi(
            std::io::Error::from_raw_os_error(1073),
        );
        let denied = WindowsServiceError::Winapi(
            std::io::Error::from_raw_os_error(5),
        );
        assert!(service_already_exists(&existing));
        assert!(!service_already_exists(&denied));
    }

    #[test]
    fn replacement_request_requires_an_existing_executable() {
        let missing = std::env::temp_dir().join(format!(
            "bincore-missing-{}.exe",
            std::process::id()
        ));
        let request = InstallRequest {
            name: "BinCoreTest".to_string(),
            display_name: "BinCore Test".to_string(),
            description: "test".to_string(),
            executable: missing,
            arguments: Vec::new(),
            start: StartMode::Manual,
        };
        assert!(validate_install_request(&request).is_err());

        let existing = std::env::current_exe().unwrap();
        let request = InstallRequest {
            executable: existing,
            ..request
        };
        assert!(validate_install_request(&request).is_ok());
    }
}
