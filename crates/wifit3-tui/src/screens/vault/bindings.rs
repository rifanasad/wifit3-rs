use super::*;

pub const BINDINGS: &[(Key, &str)] = &[
    (Key::Esc, "vault:close"),
    (Key::Char('v'), "vault:close"),
    (Key::Up, "vault:prev"),
    (Key::Char('k'), "vault:prev"),
    (Key::Down, "vault:next"),
    (Key::Char('j'), "vault:next"),
    (Key::Home, "vault:top"),
    (Key::Char('g'), "vault:top"),
    (Key::End, "vault:bottom"),
    (Key::Char('G'), "vault:bottom"),
    (Key::Tab, "vault:next-tab"),
    (Key::BackTab, "vault:prev-tab"),
    (Key::Enter, "vault:open"),
    (Key::Char('f'), "vault:edit-filter"),
    (Key::Char('/'), "vault:edit-filter"),
    (Key::Char('a'), "vault:open-add-credential"),
    (Key::Char('i'), "vault:open-import-results"),
    (Key::Char('p'), "vault:open-preferences"),
    (Key::Char('n'), "vault:open-nickname"),
];
