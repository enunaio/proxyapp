// Без консольного окна в сборке для выпуска: интерфейс не консольная программа.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    proxyapp_ui_lib::run()
}
