#include "keys.hpp"

#include <linux/input-event-codes.h>

#include <cctype>

namespace tzapp {

const char* key_name(Key k) {
    switch (k) {
        case Key::None: return "none";
        case Key::Char: return "char";
        case Key::Up: return "up";
        case Key::Down: return "down";
        case Key::Left: return "left";
        case Key::Right: return "right";
        case Key::Enter: return "enter";
        case Key::Esc: return "esc";
        case Key::Tab: return "tab";
        case Key::Backspace: return "backspace";
        case Key::Delete: return "delete";
        case Key::Home: return "home";
        case Key::End: return "end";
        case Key::PageUp: return "pageup";
        case Key::PageDown: return "pagedown";
        case Key::Help: return "help";
        case Key::Screenshot: return "screenshot";
        case Key::F1: return "f1";
        case Key::F2: return "f2";
        case Key::F3: return "f3";
        case Key::F4: return "f4";
        case Key::F5: return "f5";
    }
    return "?";
}

KeyEvent apply_dpad(KeyEvent e, bool text_entry) {
    if (text_entry || e.key != Key::Char) return e;
    switch (e.ch) {
        case 'f': e.key = Key::Up; break;
        case 'x': e.key = Key::Down; break;
        case 'z': e.key = Key::Left; break;
        case 'c': e.key = Key::Right; break;
        default: return e;
    }
    e.ch = 0;
    return e;
}

// From the official launcher keymap (cp0_keyboard_keymap.c) and the
// device's /usr/share/keymaps/tca8418_keypad_m5stack_keymap.map.
char builtin_symbol(uint16_t code) {
    switch (code) {
        case 26: return '!';
        case 27: return '@';
        case 39: return '#';
        case 40: return '$';
        case 41: return '%';
        case 43: return '^';
        case 51: return '&';
        case 52: return '*';
        case 53: return '(';
        case 94: return ')';
        case 55: return '~';
        case 69: return '`';
        case 70: return '_';
        case 71: return '-';
        case 72: return '+';
        case 73: return '=';
        case 74: return '[';
        case 75: return ']';
        case 76: return '{';
        case 77: return '}';
        case 79: return ';';
        case 80: return ':';
        case 81: return '\'';
        case 82: return '"';
        case 83: return '<';
        case 85: return '>';
        case 86: return '\\';
        case 89: return '|';
        case 90: return ',';
        case 91: return '.';
        case 92: return '/';
        case 93: return '?';
        default: return 0;
    }
}

namespace {

char us_letter(uint16_t code) {
    static const struct { uint16_t code; char ch; } letters[] = {
        {KEY_A, 'a'}, {KEY_B, 'b'}, {KEY_C, 'c'}, {KEY_D, 'd'}, {KEY_E, 'e'}, {KEY_F, 'f'},
        {KEY_G, 'g'}, {KEY_H, 'h'}, {KEY_I, 'i'}, {KEY_J, 'j'}, {KEY_K, 'k'}, {KEY_L, 'l'},
        {KEY_M, 'm'}, {KEY_N, 'n'}, {KEY_O, 'o'}, {KEY_P, 'p'}, {KEY_Q, 'q'}, {KEY_R, 'r'},
        {KEY_S, 's'}, {KEY_T, 't'}, {KEY_U, 'u'}, {KEY_V, 'v'}, {KEY_W, 'w'}, {KEY_X, 'x'},
        {KEY_Y, 'y'}, {KEY_Z, 'z'},
    };
    for (const auto& l : letters)
        if (l.code == code) return l.ch;
    return 0;
}

// US layout punctuation: unshifted, shifted.
bool us_punct(uint16_t code, char& plain, char& shifted) {
    static const struct { uint16_t code; char plain, shifted; } keys[] = {
        {KEY_1, '1', '!'}, {KEY_2, '2', '@'}, {KEY_3, '3', '#'}, {KEY_4, '4', '$'},
        {KEY_5, '5', '%'}, {KEY_6, '6', '^'}, {KEY_7, '7', '&'}, {KEY_8, '8', '*'},
        {KEY_9, '9', '('}, {KEY_0, '0', ')'}, {KEY_MINUS, '-', '_'}, {KEY_EQUAL, '=', '+'},
        {KEY_LEFTBRACE, '[', '{'}, {KEY_RIGHTBRACE, ']', '}'}, {KEY_BACKSLASH, '\\', '|'},
        {KEY_SEMICOLON, ';', ':'}, {KEY_APOSTROPHE, '\'', '"'}, {KEY_GRAVE, '`', '~'},
        {KEY_COMMA, ',', '<'}, {KEY_DOT, '.', '>'}, {KEY_SLASH, '/', '?'}, {KEY_SPACE, ' ', ' '},
        {KEY_KPMINUS, '-', '-'}, {KEY_KPPLUS, '+', '+'}, {KEY_KPDOT, '.', '.'},
    };
    for (const auto& k : keys) {
        if (k.code == code) {
            plain = k.plain;
            shifted = k.shifted;
            return true;
        }
    }
    return false;
}

}  // namespace

std::optional<KeyEvent> KeyDecoder::translate(uint16_t code) const {
    switch (code) {
        case KEY_UP: return KeyEvent::of(Key::Up);
        case KEY_DOWN: return KeyEvent::of(Key::Down);
        case KEY_LEFT: return KeyEvent::of(Key::Left);
        case KEY_RIGHT: return KeyEvent::of(Key::Right);
        case KEY_ENTER:
        case KEY_KPENTER: return KeyEvent::of(Key::Enter);
        case KEY_ESC: return KeyEvent::of(Key::Esc);
        case KEY_TAB: return KeyEvent::of(Key::Tab);
        case KEY_BACKSPACE: return KeyEvent::of(Key::Backspace);
        case KEY_DELETE: return KeyEvent::of(Key::Delete);
        case KEY_HOME: return KeyEvent::of(Key::Home);
        case KEY_END: return KeyEvent::of(Key::End);
        case KEY_PAGEUP: return KeyEvent::of(Key::PageUp);
        case KEY_PAGEDOWN: return KeyEvent::of(Key::PageDown);
        case KEY_HELP: return KeyEvent::of(Key::Help);
        case KEY_SYSRQ: return KeyEvent::of(Key::Screenshot);
        case KEY_F1: return KeyEvent::of(Key::F1);
        case KEY_F2: return KeyEvent::of(Key::F2);
        case KEY_F3: return KeyEvent::of(Key::F3);
        case KEY_F4: return KeyEvent::of(Key::F4);
        case KEY_F5: return KeyEvent::of(Key::F5);
        default: break;
    }
    // The built-in keyboard's driver already selected the Sym layer.
    if (builtin_) {
        if (char s = builtin_symbol(code)) return KeyEvent::chr(s);
    }
    if (char l = us_letter(code)) {
        bool upper = shift() != caps_;
        return KeyEvent::chr(upper ? char(std::toupper(static_cast<unsigned char>(l))) : l);
    }
    char plain = 0, shifted = 0;
    if (us_punct(code, plain, shifted)) return KeyEvent::chr(shift() ? shifted : plain);
    return std::nullopt;  // unbound (media keys, F6+, ...): consumed, never text
}

std::optional<KeyEvent> KeyDecoder::feed(uint16_t code, int32_t value) {
    if (code == KEY_LEFTSHIFT || code == KEY_RIGHTSHIFT) {
        if (value == 2) return std::nullopt;
        (code == KEY_LEFTSHIFT ? shift_l_ : shift_r_) = value != 0;
        return std::nullopt;
    }
    if (code == KEY_CAPSLOCK) {
        if (value == 1) caps_ = !caps_;
        return std::nullopt;
    }
    if (value == 0) {
        auto it = held_.find(code);
        if (it == held_.end()) return std::nullopt;  // press was never seen
        KeyEvent e = it->second;
        held_.erase(it);
        e.pressed = false;
        e.repeat = false;
        return e;
    }
    if (value == 2) {
        auto it = held_.find(code);
        if (it == held_.end()) return std::nullopt;
        KeyEvent e = it->second;
        e.repeat = true;
        return e;
    }
    auto e = translate(code);
    if (!e) return std::nullopt;
    held_[code] = *e;
    return e;
}

void KeyDecoder::reset() {
    shift_l_ = shift_r_ = false;
    held_.clear();
}

}  // namespace tzapp
