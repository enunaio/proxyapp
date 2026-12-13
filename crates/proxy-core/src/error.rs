use thiserror::Error;

pub type Result<T> = std::result::Result<T, CoreError>;

/// Errors that carry no secrets. Every variant is safe to show in the UI and
/// to write to the log file.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("адрес прокси записан неверно: {0}")]
    InvalidProxyUrl(String),

    #[error("поле «{field}» заполнено неверно: {reason}")]
    InvalidField { field: &'static str, reason: String },

    #[error("переход состояния {from} → {to} не разрешён")]
    IllegalTransition { from: String, to: String },

    #[error("профиль не найден")]
    ProfileNotFound,
}
