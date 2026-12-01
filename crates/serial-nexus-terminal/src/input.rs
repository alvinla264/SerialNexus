//! Key mapping for the two panes. Kept free of crossterm types so the input
//! seam can be tested without a terminal.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::state::{AppState, Focus, View};

/// A key the TUI understands, independent of the terminal library.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Esc,
    Tab,
    BackTab,
    Backspace,
    Delete,
    Insert,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    F(u8),
    Ctrl(char),
}

/// What a key asks the app to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Quit,
    Select(i32),
    OpenSelected,
    DisconnectSelected,
    StartBaudPrompt,
    /// Move the keyboard focus between the sidebar and the right pane.
    ToggleFocus,
    PromptChar(char),
    PromptBackspace,
    PromptSubmit,
    PromptCancel,
    /// Bytes for the shown device. Never drawn locally unless local echo is
    /// on.
    Write(Vec<u8>),
    /// Scroll the scrollback view back (`> 0`) or forward by lines.
    Scroll(i32),
    /// Show the highlighted device's kept rows in the right pane.
    EnterScrollback,
    /// Leave the scrollback view for the live stream.
    LeaveScrollback,
    /// Cancel a pending baud prompt and move the keyboard focus.
    PromptCancelFocus,
    /// Open the settings that the sidebar button offers.
    OpenSettings,
    SettingsMove(i32),
    SettingsToggle,
    /// Start typing into the selected sharing address or port row.
    SettingsBeginEdit,
    SettingsEditChar(char),
    SettingsEditBackspace,
    /// Stop editing the text row, keeping what was typed in the draft.
    SettingsEditDone,
    SettingsSave,
    SettingsCancel,
    /// Open the owner's Share page. Selecting or activating the sidebar entry
    /// never starts, stops or connects anything.
    OpenShare,
    /// Ask for a remote host's address, port and sharing key.
    ConnectRemote,
    /// Move the Share page selection over its fields, devices and buttons.
    ShareMove(i32),
    /// Start or stop editing the selected Share address or port.
    ShareBeginEdit,
    ShareEditChar(char),
    ShareEditBackspace,
    /// Stop editing the text row, keeping what was typed in the draft.
    ShareEditDone,
    /// Toggle the selected Share device checkbox.
    ShareToggleDraft,
    /// Activate the selected Share row (a device or an explicit button).
    ShareActivate,
    /// Save the Share draft without activating whichever row is selected.
    ShareSave,
    /// Cancel the Share draft, a pending confirmation, or leave the page.
    ShareCancel,
    /// Scroll the Share page's key/details area.
    ShareScroll(i32),
    /// Clear the whole key in the Connect form, keeping address and port.
    ConnectClearKey,
    /// Dismiss the visible serious warning from the sidebar.
    DismissNotice,
    /// Switch the Connect form between the sharing key and older-host fields.
    ConnectToggleMode,
    ConnectChar(char),
    ConnectBackspace,
    ConnectNext(i32),
    ConnectSubmit,
    ConnectCancel,
    /// Open the form that saves one endpoint's MCP/AI pairing.
    McpPairRemote,
    McpChar(char),
    McpBackspace,
    McpNext(i32),
    McpSubmit,
    McpConfirmSave,
    McpCancel,
    /// Show or hide the older host fields on the Share page.
    PairingToggleAdvanced,
    /// Ask the terminal to copy the complete Long Human key to its clipboard.
    CopyHumanKey,
    /// Ask the terminal to copy the complete Long MCP/AI key to its clipboard.
    CopyAiKey,
    /// Show the complete Long Human key as one soft-wrapped line for manual copy.
    ShowHumanKey,
    /// Show the complete Long MCP/AI key as one soft-wrapped line for manual copy.
    ShowAiKey,
    /// Scroll the pairing information back (`> 0`) or forward by lines.
    PairingScroll(i32),
    Ignore,
}

/// Map a key to an action for the current state.
///
/// The stream is a transparent terminal: every key it can encode goes to the
/// shown device, `Tab` and `Ctrl+Q` included. Only `Ctrl+]` leaves it, which is
/// why the sidebar's `]` sends a literal `Ctrl+]`. The sidebar is the command
/// surface: `Ctrl+Q` quits there, `b` shows the highlighted device's scrollback,
/// `s` and `p` open the Share page, `c` opens the Connect page, and the
/// buttons are rows of it; none of them starts or stops sharing by itself. The scrollback view navigates
/// with the arrow and page keys; they never reach the device from there.
///
/// The device keys always belong to the *shown* device, never to the sidebar's
/// highlighted row.
pub fn map_key(state: &AppState, key: Key) -> Action {
    if state.prompt.is_some() {
        return match key {
            // The prompt belongs to the sidebar, so the sidebar's quit still
            // works while it is open.
            Key::Ctrl('q') | Key::F(10) if state.focus == Focus::Sidebar => Action::Quit,
            Key::Char(ch) => Action::PromptChar(ch),
            Key::Enter => Action::PromptSubmit,
            Key::Esc => Action::PromptCancel,
            // The prompt is modal, but the focus shortcut still works: it
            // drops the prompt and moves to the other pane.
            Key::Ctrl(']') => Action::PromptCancelFocus,
            Key::Backspace => Action::PromptBackspace,
            _ => Action::Ignore,
        };
    }
    if key == Key::Ctrl(']') {
        // The focus moves even while Settings or the Share page are open:
        // the sidebar stays visible beside them, and the draft is kept.
        return Action::ToggleFocus;
    }
    // A text field belongs to the right pane. Once focus moves to the sidebar
    // (Ctrl+]), its keys act on the sidebar, not on the hidden field.
    if state.settings_editing && state.view == View::Settings && state.focus == Focus::Right {
        return match key {
            Key::Ctrl('s') => Action::SettingsSave,
            Key::Esc => Action::SettingsCancel,
            Key::Enter => Action::SettingsEditDone,
            Key::Backspace => Action::SettingsEditBackspace,
            Key::Char(ch) if ch.is_ascii_graphic() => Action::SettingsEditChar(ch),
            Key::Tab | Key::BackTab => Action::SettingsEditDone,
            _ => Action::Ignore,
        };
    }
    if state.view == View::Connect && state.focus == Focus::Right {
        return match key {
            Key::Esc => Action::ConnectCancel,
            Key::Ctrl('a') => Action::ConnectToggleMode,
            Key::Ctrl('l') => Action::ConnectClearKey,
            Key::Delete
                if state
                    .connect
                    .as_ref()
                    .is_some_and(|form| form.field == crate::state::ConnectField::Key) =>
            {
                Action::ConnectClearKey
            }
            Key::Enter => Action::ConnectSubmit,
            Key::Tab | Key::Down => Action::ConnectNext(1),
            Key::BackTab | Key::Up => Action::ConnectNext(-1),
            Key::Backspace => Action::ConnectBackspace,
            // Every character reaches the form, including the space or
            // non-ASCII character that makes a pasted key invalid.
            Key::Char(ch) => Action::ConnectChar(ch),
            _ => Action::Ignore,
        };
    }
    if state.view == View::McpPair && state.focus == Focus::Right {
        return match key {
            Key::Esc => Action::McpCancel,
            Key::Enter => Action::McpSubmit,
            Key::Ctrl('s')
                if state
                    .mcp_pair
                    .as_ref()
                    .is_some_and(|form| form.confirm_replace) =>
            {
                Action::McpConfirmSave
            }
            Key::Tab | Key::Down => Action::McpNext(1),
            Key::BackTab | Key::Up => Action::McpNext(-1),
            Key::Backspace => Action::McpBackspace,
            Key::Char(ch) => Action::McpChar(ch),
            _ => Action::Ignore,
        };
    }
    if state.view == View::Settings && state.focus == Focus::Right {
        let kind = state.settings_kind(state.settings_row);
        return match key {
            Key::Ctrl('s') => Action::SettingsSave,
            Key::Esc => Action::SettingsCancel,
            Key::Tab | Key::Down | Key::Char('j') => Action::SettingsMove(1),
            Key::BackTab | Key::Up | Key::Char('k') => Action::SettingsMove(-1),
            Key::Char(' ') => match kind {
                Some(row) if row.is_text_field() => Action::Ignore,
                _ => Action::SettingsToggle,
            },
            Key::Enter => match kind {
                Some(row) if row.is_text_field() => Action::SettingsBeginEdit,
                _ => Action::SettingsToggle,
            },
            // Typing is not a command in the settings; only the two text rows
            // take it, and only after Enter started editing them.
            _ => Action::Ignore,
        };
    }
    match (state.focus, state.view) {
        (Focus::Sidebar, _) => match key {
            Key::Ctrl('q') | Key::F(10) => Action::Quit,
            // The sidebar can still feed the shown device while the right
            // pane is its stream: `]` is the literal Ctrl+] the stream cannot
            // send without leaving it. It writes nothing while the settings,
            // scrollback or Share page own the pane.
            Key::Char(']') if state.view == View::Stream => Action::Write(vec![0x1d]),
            Key::Up | Key::Char('k') => Action::Select(-1),
            Key::Down | Key::Char('j') => Action::Select(1),
            Key::PageUp => Action::Select(-10),
            Key::PageDown => Action::Select(10),
            Key::Home => Action::Select(i32::MIN),
            Key::End => Action::Select(i32::MAX),
            Key::Enter | Key::Char('o') => Action::OpenSelected,
            // `b` is the scrollback of the attached device under the
            // highlight; a closed device has no scrollback, so `b` keeps
            // asking for its baud rate.
            Key::Char('b') if state.highlighted_session().is_some() => Action::EnterScrollback,
            Key::Char('b') => Action::StartBaudPrompt,
            Key::Char('d') => Action::DisconnectSelected,
            Key::Char('s') | Key::Char('p') => Action::OpenShare,
            Key::Char('c') => Action::ConnectRemote,
            Key::Char('m') => Action::McpPairRemote,
            Key::Char('x') if state.has_warning() => Action::DismissNotice,
            _ => Action::Ignore,
        },
        (Focus::Right, View::Stream) => match encode_key(key) {
            Some(bytes) => Action::Write(bytes),
            None => Action::Ignore,
        },
        (Focus::Right, View::Scrollback) => match key {
            // Navigation, not device input: nothing typed here is forwarded.
            Key::Up => Action::Scroll(1),
            Key::Down => Action::Scroll(-1),
            Key::PageUp => Action::Scroll(state.rows().max(1) as i32),
            Key::PageDown => Action::Scroll(-(state.rows().max(1) as i32)),
            Key::Esc => Action::LeaveScrollback,
            _ => Action::Ignore,
        },
        (Focus::Right, View::Share) => {
            if state.share_editing {
                return match key {
                    Key::Enter | Key::Esc | Key::Tab | Key::BackTab => Action::ShareEditDone,
                    Key::Backspace => Action::ShareEditBackspace,
                    Key::Char(ch) if ch.is_ascii_graphic() => Action::ShareEditChar(ch),
                    _ => Action::Ignore,
                };
            }
            match key {
                Key::Esc => Action::ShareCancel,
                Key::Up | Key::BackTab => Action::ShareMove(-1),
                Key::Down | Key::Tab | Key::Char('j') => Action::ShareMove(1),
                Key::Char('k') => Action::ShareMove(-1),
                Key::Enter => Action::ShareActivate,
                Key::Char(' ') => Action::ShareToggleDraft,
                Key::Ctrl('s') => Action::ShareSave,
                Key::PageUp => Action::ShareScroll(-(state.rows().max(1) as i32)),
                Key::PageDown => Action::ShareScroll(state.rows().max(1) as i32),
                _ => Action::Ignore,
            }
        }
        // The settings and connect branches above own their right-focused
        // views; the left-focused ones take the sidebar's commands instead.
        (Focus::Right, View::Settings | View::Connect | View::McpPair) => Action::Ignore,
    }
}

/// Translate a terminal key event into the TUI's key.
///
/// Ctrl+] is the one key the terminal keeps. A terminal that is not speaking
/// the enhanced keyboard protocol sends it as the raw `0x1d` byte, which
/// crossterm decodes as Ctrl+5; the enhanced protocol sends `Ctrl+]` directly.
/// Both spell the same key here, so the toggle works either way.
pub fn translate_for_state(state: &AppState, event: KeyEvent) -> Option<Key> {
    if event.kind == crossterm::event::KeyEventKind::Release
        || (state.view == View::McpPair && event.kind == crossterm::event::KeyEventKind::Repeat)
    {
        return None;
    }
    translate(event)
}

pub fn translate(event: KeyEvent) -> Option<Key> {
    let control = event.modifiers.contains(KeyModifiers::CONTROL);
    match event.code {
        KeyCode::Char(']') if control => Some(Key::Ctrl(']')),
        KeyCode::Char('5') if control => Some(Key::Ctrl(']')),
        KeyCode::Char(ch) if control => Some(Key::Ctrl(ch.to_ascii_lowercase())),
        KeyCode::Char(ch) => Some(Key::Char(ch)),
        KeyCode::Enter => Some(Key::Enter),
        KeyCode::Esc => Some(Key::Esc),
        KeyCode::Tab => Some(Key::Tab),
        KeyCode::BackTab => Some(Key::BackTab),
        KeyCode::Backspace => Some(Key::Backspace),
        KeyCode::Delete => Some(Key::Delete),
        KeyCode::Insert => Some(Key::Insert),
        KeyCode::Up => Some(Key::Up),
        KeyCode::Down => Some(Key::Down),
        KeyCode::Left => Some(Key::Left),
        KeyCode::Right => Some(Key::Right),
        KeyCode::Home => Some(Key::Home),
        KeyCode::End => Some(Key::End),
        KeyCode::PageUp => Some(Key::PageUp),
        KeyCode::PageDown => Some(Key::PageDown),
        KeyCode::F(number) => Some(Key::F(number)),
        _ => None,
    }
}

/// Bytes a stream-focused key sends to the shown device.
///
/// This is ordinary terminal input: arrows are ANSI sequences, Enter is CR and
/// Backspace is DEL. Human writes are echoed locally only when the `local_echo`
/// setting is on (see [`echo_key`]).
pub fn encode_key(key: Key) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = match key {
        Key::Char(ch) => {
            let mut buffer = [0u8; 4];
            ch.encode_utf8(&mut buffer).as_bytes().to_vec()
        }
        Key::Enter => vec![b'\r'],
        Key::Esc => vec![0x1b],
        Key::Tab => vec![b'\t'],
        Key::BackTab => b"\x1b[Z".to_vec(),
        Key::Backspace => vec![0x7f],
        Key::Delete => b"\x1b[3~".to_vec(),
        Key::Insert => b"\x1b[2~".to_vec(),
        Key::Up => b"\x1b[A".to_vec(),
        Key::Down => b"\x1b[B".to_vec(),
        Key::Right => b"\x1b[C".to_vec(),
        Key::Left => b"\x1b[D".to_vec(),
        Key::Home => b"\x1b[H".to_vec(),
        Key::End => b"\x1b[F".to_vec(),
        Key::PageUp => b"\x1b[5~".to_vec(),
        Key::PageDown => b"\x1b[6~".to_vec(),
        Key::F(number) => match number {
            1 => b"\x1bOP".to_vec(),
            2 => b"\x1bOQ".to_vec(),
            3 => b"\x1bOR".to_vec(),
            4 => b"\x1bOS".to_vec(),
            5 => b"\x1b[15~".to_vec(),
            6 => b"\x1b[17~".to_vec(),
            7 => b"\x1b[18~".to_vec(),
            8 => b"\x1b[19~".to_vec(),
            9 => b"\x1b[20~".to_vec(),
            10 => b"\x1b[21~".to_vec(),
            11 => b"\x1b[23~".to_vec(),
            12 => b"\x1b[24~".to_vec(),
            _ => return None,
        },
        Key::Ctrl(ch) => {
            let upper = ch.to_ascii_uppercase();
            if upper.is_ascii_alphabetic() {
                vec![(upper as u8) & 0x1f]
            } else {
                return None;
            }
        }
    };
    Some(bytes)
}

/// Bytes to echo locally for a key typed in the stream.
///
/// Echo is deliberately narrower than [`encode_key`]: only printable text and
/// the editing keys a person expects to see are echoed. Escape sequences for
/// arrows and function keys are not, because echoing them would move the local
/// cursor instead of showing what was typed.
pub fn echo_key(key: Key) -> Option<Vec<u8>> {
    match key {
        Key::Char(ch) => {
            let mut buffer = [0u8; 4];
            Some(ch.encode_utf8(&mut buffer).as_bytes().to_vec())
        }
        Key::Enter => Some(b"\r\n".to_vec()),
        Key::Tab => Some(b"\t".to_vec()),
        // Move back over the character and erase it, like a terminal does.
        Key::Backspace => Some(b"\x08 \x08".to_vec()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::DeviceEntry;

    fn state_with_device() -> AppState {
        let mut state = AppState::new(20, 80);
        state.set_devices(vec![DeviceEntry::new("/dev/ttyUSB0")]);
        state
    }

    fn state_with_two_devices() -> AppState {
        let mut state = AppState::new(20, 80);
        state.set_devices(vec![
            DeviceEntry::new("/dev/ttyUSB0"),
            DeviceEntry::new("/dev/ttyUSB1"),
        ]);
        state
    }

    #[test]
    fn sidebar_keys_select_open_disconnect_and_prompt() {
        let state = state_with_device();
        assert_eq!(map_key(&state, Key::Down), Action::Select(1));
        assert_eq!(map_key(&state, Key::Enter), Action::OpenSelected);
        assert_eq!(map_key(&state, Key::Char('o')), Action::OpenSelected);
        assert_eq!(map_key(&state, Key::Char('d')), Action::DisconnectSelected);
        assert_eq!(map_key(&state, Key::Char('b')), Action::StartBaudPrompt);
        assert_eq!(map_key(&state, Key::Ctrl('q')), Action::Quit);
        assert_eq!(map_key(&state, Key::F(10)), Action::Quit);
    }

    #[test]
    fn ctrl_bracket_switches_focus_from_either_pane() {
        let mut state = state_with_device();
        assert_eq!(state.focus, Focus::Sidebar);
        assert_eq!(map_key(&state, Key::Ctrl(']')), Action::ToggleFocus);
        state.focus = Focus::Right;
        assert_eq!(map_key(&state, Key::Ctrl(']')), Action::ToggleFocus);
    }

    #[test]
    fn the_stream_is_transparent_for_tab_and_ctrl_q() {
        let mut state = state_with_device();
        state.add_session(7, "/dev/ttyUSB0", 115_200, None);
        assert_eq!(state.focus, Focus::Sidebar);
        state.focus = Focus::Right;
        assert_eq!(map_key(&state, Key::Tab), Action::Write(b"\t".to_vec()));
        assert_eq!(
            map_key(&state, Key::Ctrl('q')),
            Action::Write(vec![0x11]),
            "Ctrl+Q is the device's XON/XOFF, not a quit"
        );
        assert_eq!(
            map_key(&state, Key::Char('?')),
            Action::Write(b"?".to_vec())
        );
        assert_eq!(
            map_key(&state, Key::Char('A')),
            Action::Write(b"A".to_vec())
        );
        assert_eq!(map_key(&state, Key::Enter), Action::Write(b"\r".to_vec()));
        assert_eq!(map_key(&state, Key::Up), Action::Write(b"\x1b[A".to_vec()));
        assert_eq!(
            map_key(&state, Key::F(10)),
            Action::Write(b"\x1b[21~".to_vec())
        );
    }

    #[test]
    fn the_sidebar_sends_only_the_literal_ctrl_bracket_to_the_shown_device() {
        let mut state = state_with_two_devices();
        state.add_session(7, "/dev/ttyUSB0", 115_200, None);
        // The highlight moves to another row; the shown device does not.
        state.select_index(1);
        assert_eq!(map_key(&state, Key::Char(']')), Action::Write(vec![0x1d]));
        assert_eq!(
            map_key(&state, Key::Tab),
            Action::Ignore,
            "typed device input belongs to the focused stream"
        );
        // Printable commands are still commands here.
        assert_eq!(map_key(&state, Key::Char('b')), Action::StartBaudPrompt);
    }

    #[test]
    fn the_sidebar_writes_nothing_while_settings_or_scrollback_own_the_pane() {
        let mut state = state_with_two_devices();
        state.add_session(7, "/dev/ttyUSB0", 115_200, None);
        state.begin_settings();
        state.focus = Focus::Sidebar;
        assert_eq!(map_key(&state, Key::Char(']')), Action::Ignore);
        assert_eq!(map_key(&state, Key::Tab), Action::Ignore);

        state.view = View::Scrollback;
        assert_eq!(map_key(&state, Key::Char(']')), Action::Ignore);
        assert_eq!(map_key(&state, Key::Tab), Action::Ignore);

        state.view = View::Stream;
        assert_eq!(map_key(&state, Key::Char(']')), Action::Write(vec![0x1d]));
        assert_eq!(map_key(&state, Key::Tab), Action::Ignore);
    }

    #[test]
    fn prompt_takes_digits_enter_escape_backspace() {
        let mut state = state_with_device();
        state.begin_baud_prompt();
        assert_eq!(map_key(&state, Key::Char('9')), Action::PromptChar('9'));
        assert_eq!(map_key(&state, Key::Enter), Action::PromptSubmit);
        assert_eq!(map_key(&state, Key::Esc), Action::PromptCancel);
        assert_eq!(map_key(&state, Key::Backspace), Action::PromptBackspace);
        // Ctrl+] drops the prompt so the focus can move.
        assert_eq!(map_key(&state, Key::Ctrl(']')), Action::PromptCancelFocus);
    }

    #[test]
    fn ctrl_bracket_arrives_as_both_terminal_encodings() {
        use crossterm::event::KeyEvent;
        // The enhanced keyboard protocol names the key.
        assert_eq!(
            translate(KeyEvent::new(KeyCode::Char(']'), KeyModifiers::CONTROL)),
            Some(Key::Ctrl(']'))
        );
        // A plain terminal sends the raw 0x1d byte, which crossterm decodes
        // as Ctrl+5: the same key has to come out here.
        assert_eq!(
            translate(KeyEvent::new(KeyCode::Char('5'), KeyModifiers::CONTROL)),
            Some(Key::Ctrl(']'))
        );
        assert_eq!(
            translate(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::CONTROL)),
            Some(Key::Ctrl('q'))
        );
        assert_eq!(
            translate(KeyEvent::new(KeyCode::Char(']'), KeyModifiers::NONE)),
            Some(Key::Char(']'))
        );
    }

    #[test]
    fn the_sidebar_quits_even_with_the_baud_prompt_open() {
        let mut state = state_with_device();
        state.begin_baud_prompt();
        assert_eq!(map_key(&state, Key::Ctrl('q')), Action::Quit);
        assert_eq!(map_key(&state, Key::F(10)), Action::Quit);
    }

    #[test]
    fn escape_sequence_encoding_is_standard() {
        assert_eq!(encode_key(Key::Esc), Some(b"\x1b".to_vec()));
        assert_eq!(encode_key(Key::Backspace), Some(vec![0x7f]));
        assert_eq!(encode_key(Key::F(1)), Some(b"\x1bOP".to_vec()));
        assert_eq!(encode_key(Key::Ctrl('@')), None);
    }

    #[test]
    fn settings_takes_tab_arrows_space_ctrl_s_and_escape() {
        let mut state = state_with_device();
        state.begin_settings();
        assert_eq!(state.view, View::Settings);
        assert_eq!(state.focus, Focus::Right);
        assert_eq!(map_key(&state, Key::Tab), Action::SettingsMove(1));
        assert_eq!(map_key(&state, Key::BackTab), Action::SettingsMove(-1));
        assert_eq!(map_key(&state, Key::Down), Action::SettingsMove(1));
        assert_eq!(map_key(&state, Key::Up), Action::SettingsMove(-1));
        assert_eq!(map_key(&state, Key::Char(' ')), Action::SettingsToggle);
        assert_eq!(map_key(&state, Key::Enter), Action::SettingsToggle);
        assert_eq!(map_key(&state, Key::Ctrl('s')), Action::SettingsSave);
        assert_eq!(map_key(&state, Key::Esc), Action::SettingsCancel);
        // Nothing typed here reaches a device.
        assert_eq!(map_key(&state, Key::Char('x')), Action::Ignore);
        // The focus can still move to the sidebar; the settings stay open.
        assert_eq!(map_key(&state, Key::Ctrl(']')), Action::ToggleFocus);
    }

    #[test]
    fn the_sidebar_opens_scrollback_for_an_attached_device_under_the_highlight() {
        let mut state = state_with_device();
        assert_eq!(
            map_key(&state, Key::Char('b')),
            Action::StartBaudPrompt,
            "a closed device has no scrollback: b still asks for its baud"
        );
        state.add_session(7, "/dev/ttyUSB0", 115_200, None);
        assert_eq!(map_key(&state, Key::Char('b')), Action::EnterScrollback);
    }

    #[test]
    fn the_scrollback_view_navigates_and_escape_returns_to_live() {
        let mut state = state_with_device();
        state.add_session(7, "/dev/ttyUSB0", 115_200, None);
        state.view = View::Scrollback;
        state.focus = Focus::Right;
        assert_eq!(map_key(&state, Key::Up), Action::Scroll(1));
        assert_eq!(map_key(&state, Key::Down), Action::Scroll(-1));
        assert_eq!(map_key(&state, Key::PageUp), Action::Scroll(20));
        assert_eq!(map_key(&state, Key::PageDown), Action::Scroll(-20));
        assert_eq!(map_key(&state, Key::Esc), Action::LeaveScrollback);
        // The scroll keys never reach the device from here…
        assert_eq!(map_key(&state, Key::Char('a')), Action::Ignore);
        assert_eq!(map_key(&state, Key::Tab), Action::Ignore);
        assert_eq!(map_key(&state, Key::Ctrl('q')), Action::Ignore);
        // …but Ctrl+] still leaves for the sidebar.
        assert_eq!(map_key(&state, Key::Ctrl(']')), Action::ToggleFocus);
    }

    #[test]
    fn the_stream_keeps_every_key_for_the_device_including_shifted_pages() {
        let mut state = state_with_device();
        state.add_session(7, "/dev/ttyUSB0", 115_200, None);
        state.focus = Focus::Right;
        // Shift does not turn the page keys into terminal commands: the device
        // sees the same bytes as before.
        use crossterm::event::KeyEvent;
        let shifted = translate(KeyEvent::new(KeyCode::PageUp, KeyModifiers::SHIFT));
        assert_eq!(shifted, Some(Key::PageUp));
        assert_eq!(
            map_key(&state, Key::PageUp),
            Action::Write(b"\x1b[5~".to_vec())
        );
        assert_eq!(
            map_key(&state, Key::PageDown),
            Action::Write(b"\x1b[6~".to_vec())
        );
        assert_eq!(map_key(&state, Key::Esc), Action::Write(b"\x1b".to_vec()));
    }

    #[test]
    fn echo_shows_printed_and_editing_keys_only() {
        assert_eq!(echo_key(Key::Char('A')), Some(b"A".to_vec()));
        assert_eq!(echo_key(Key::Enter), Some(b"\r\n".to_vec()));
        assert_eq!(echo_key(Key::Tab), Some(b"\t".to_vec()));
        assert_eq!(echo_key(Key::Backspace), Some(b"\x08 \x08".to_vec()));
        assert_eq!(echo_key(Key::Up), None);
        assert_eq!(echo_key(Key::Ctrl('c')), None);
    }
}

#[cfg(test)]
mod sharing_input_tests {
    use super::*;
    use crate::state::{ConnectForm, DeviceEntry, McpPairForm};

    fn state() -> AppState {
        let mut state = AppState::new(20, 80);
        state.set_devices(vec![DeviceEntry::new("/dev/ttyUSB0")]);
        state
    }

    #[test]
    fn the_sidebar_opens_sharing_and_remote_connect_pages_only() {
        let state = state();
        assert_eq!(map_key(&state, Key::Char('s')), Action::OpenShare);
        assert_eq!(map_key(&state, Key::Char('p')), Action::OpenShare);
        assert_eq!(map_key(&state, Key::Char('c')), Action::ConnectRemote);
        assert_eq!(
            map_key(&state, Key::Enter),
            Action::OpenSelected,
            "Enter on the highlighted Share entry only opens its page"
        );
    }

    #[test]
    fn ctrl_s_on_the_share_page_saves_instead_of_activating_the_selection() {
        let mut state = state();
        state.view = View::Share;
        state.focus = Focus::Right;
        state.share_row = state
            .share_rows()
            .iter()
            .position(|row| *row == crate::state::ShareRow::StartStop)
            .expect("Start row");
        assert_eq!(map_key(&state, Key::Ctrl('s')), Action::ShareSave);
    }

    #[test]
    fn the_share_page_navigates_fields_and_buttons_without_device_input() {
        let mut state = state();
        state.view = View::Share;
        state.focus = Focus::Right;
        assert_eq!(map_key(&state, Key::Down), Action::ShareMove(1));
        assert_eq!(map_key(&state, Key::Up), Action::ShareMove(-1));
        assert_eq!(map_key(&state, Key::PageDown), Action::ShareScroll(20));
        assert_eq!(map_key(&state, Key::Esc), Action::ShareCancel);
        assert_eq!(map_key(&state, Key::Enter), Action::ShareActivate);
        assert_eq!(
            map_key(&state, Key::Char('x')),
            Action::Ignore,
            "nothing typed on the Share page reaches a device"
        );
    }

    #[test]
    fn only_a_pending_warning_binds_x_to_dismiss_and_a_stream_keeps_it() {
        let mut state = state();
        assert_eq!(
            map_key(&state, Key::Char('x')),
            Action::Ignore,
            "x is an ordinary command key only when a warning needs dismissing"
        );
        state.warning("write uncertain");
        assert_eq!(map_key(&state, Key::Char('x')), Action::DismissNotice);
        // A focused serial stream never loses a keystroke to the notice UI.
        state.add_session(7, "/dev/ttyUSB0", 115_200, None);
        state.focus = Focus::Right;
        state.view = View::Stream;
        assert_eq!(
            map_key(&state, Key::Char('x')),
            Action::Write(b"x".to_vec())
        );
    }

    #[test]
    fn moving_focus_leaves_the_settings_text_field() {
        let mut state = state();
        state.begin_settings();
        state.settings_row = 2; // the share address
        assert!(state.begin_settings_edit());
        state.focus = Focus::Sidebar;
        assert_eq!(
            map_key(&state, Key::Char('s')),
            Action::OpenShare,
            "the sidebar owns keys once focus moved there"
        );
        assert_eq!(map_key(&state, Key::Char('x')), Action::Ignore);
    }

    #[test]
    fn settings_rows_edit_text_toggle_checkboxes_and_leave_on_escape() {
        let mut state = state();
        state.begin_settings();
        state.settings_row = 4; // the device checkbox
        assert_eq!(map_key(&state, Key::Char(' ')), Action::SettingsToggle);
        state.settings_row = 2; // the address
        assert_eq!(
            map_key(&state, Key::Char(' ')),
            Action::Ignore,
            "Space must not clear an address field"
        );
        assert_eq!(map_key(&state, Key::Enter), Action::SettingsBeginEdit);
        state.settings_editing = true;
        assert_eq!(
            map_key(&state, Key::Char('a')),
            Action::SettingsEditChar('a')
        );
        assert_eq!(
            map_key(&state, Key::Backspace),
            Action::SettingsEditBackspace
        );
        assert_eq!(map_key(&state, Key::Esc), Action::SettingsCancel);
        assert_eq!(map_key(&state, Key::Ctrl('s')), Action::SettingsSave);
    }

    #[test]
    fn the_connect_form_switches_between_a_key_and_the_older_fields() {
        let mut state = AppState::new(24, 80);
        state.view = View::Connect;
        state.focus = Focus::Right;
        state.connect = Some(ConnectForm::new());
        assert_eq!(
            map_key(&state, Key::Ctrl('a')),
            Action::ConnectToggleMode,
            "Ctrl+A shows the older host fields"
        );
        assert_eq!(map_key(&state, Key::Char('a')), Action::ConnectChar('a'));
        assert_eq!(
            map_key(&state, Key::Char(' ')),
            Action::ConnectChar(' '),
            "a space reaches the field so it can be reported, not dropped"
        );
        state.connect = Some(ConnectForm::advanced());
        assert_eq!(map_key(&state, Key::Enter), Action::ConnectSubmit);
    }

    #[test]
    fn pairing_ignores_repeat_events_and_requires_a_distinct_save_key() {
        let mut state = state();
        state.view = View::McpPair;
        state.focus = Focus::Right;
        state.mcp_pair = Some(McpPairForm::new());
        assert_eq!(map_key(&state, Key::Ctrl('s')), Action::Ignore);
        state.mcp_pair.as_mut().expect("form").confirm_replace = true;
        let repeat = KeyEvent::new_with_kind(
            KeyCode::Char('s'),
            KeyModifiers::CONTROL,
            crossterm::event::KeyEventKind::Repeat,
        );
        assert!(
            translate_for_state(&state, repeat).is_none(),
            "a repeat is not save consent"
        );
        let press = KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL);
        assert_eq!(
            translate_for_state(&state, press).map(|key| map_key(&state, key)),
            Some(Action::McpConfirmSave)
        );
        assert_eq!(
            map_key(&state, Key::Enter),
            Action::McpSubmit,
            "Enter remains the candidate action, never save"
        );
        state.view = View::Stream;
        assert!(
            translate_for_state(&state, repeat).is_some(),
            "ordinary terminal repeat behavior is unchanged"
        );
    }

    #[test]
    fn the_sidebar_opens_mcp_pairing_and_the_pairing_view_its_older_details() {
        let mut state = AppState::new(24, 80);
        assert_eq!(map_key(&state, Key::Char('m')), Action::McpPairRemote);
        state.view = View::Share;
        state.focus = Focus::Right;
        for key in ['a', 'c', 'C', 'v', 'V'] {
            assert_eq!(
                map_key(&state, Key::Char(key)),
                Action::Ignore,
                "ordinary text key {key:?} must not trigger a hidden Share action"
            );
        }
        assert_eq!(map_key(&state, Key::Enter), Action::ShareActivate);
        state.view = View::McpPair;
        assert_eq!(map_key(&state, Key::Char('a')), Action::McpChar('a'));
        state.mcp_pair = Some(McpPairForm::new());
        assert_eq!(map_key(&state, Key::Tab), Action::McpNext(1));
        assert_eq!(map_key(&state, Key::Enter), Action::McpSubmit);
        assert_eq!(map_key(&state, Key::Esc), Action::McpCancel);
    }
}
