mod access;
#[cfg(target_os = "windows")]
mod clipboard;
#[cfg(target_os = "windows")]
mod displays;
mod drops;
mod field;
mod glide;
#[cfg(target_os = "windows")]
mod hello;
#[cfg(feature = "capture")]
mod lifecycle;
mod media;
#[cfg(target_os = "linux")]
mod monitors;
mod pinch;
#[cfg(target_os = "linux")]
mod notifications;
#[cfg(target_os = "windows")]
mod passkeys;
#[cfg(target_os = "linux")]
mod portal;
mod scroll;
mod stage;
mod surface;
mod text;
#[cfg(target_os = "windows")]
mod trace;
mod window;
#[cfg(target_os = "windows")]
mod workspace;

#[cfg(feature = "capture")]
pub fn surface_lifecycle() -> bool {
    lifecycle::check()
}
