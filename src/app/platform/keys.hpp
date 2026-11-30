#pragma once
// Cardputer Zero keyboard decoding (no LVGL, no I/O, so it is unit tested
// on the desktop). The evdev reader feeds raw EV_KEY records in and gets
// semantic keys out.
#include <cstdint>
#include <map>
#include <optional>

namespace tzapp {

enum class Key : uint8_t {
    None, Char, Up, Down, Left, Right, Enter, Esc, Tab, Backspace, Delete,
    Home, End, PageUp, PageDown, Help, Screenshot, F1, F2, F3, F4, F5,
};

struct KeyEvent {
    Key key = Key::None;
    char ch = 0;          // for Key::Char
    bool pressed = true;  // false on release
    bool repeat = false;  // kernel auto-repeat

    static KeyEvent chr(char c) { KeyEvent e; e.key = Key::Char; e.ch = c; return e; }
    static KeyEvent of(Key k) { KeyEvent e; e.key = k; return e; }
};

const char* key_name(Key k);

// Bare F/X/Z/C act as a d-pad (Up/Down/Left/Right) outside text entry, as
// the Cardputer Zero guide recommends. Fn+F/X/Z/C already arrive as arrows.
KeyEvent apply_dpad(KeyEvent e, bool text_entry);

class KeyDecoder {
public:
    // builtin = the tca8418 keyboard. Its driver has already applied the Sym
    // layer and sends these 32 codes for the printed symbols; on any other
    // keyboard the same codes mean ordinary US keys.
    explicit KeyDecoder(bool builtin) : builtin_(builtin) {}

    // One EV_KEY record (value 0 release, 1 press, 2 repeat). Returns the
    // decoded key, or nothing for modifiers and unbound keys. A release
    // always reports what the key meant when it was pressed.
    std::optional<KeyEvent> feed(uint16_t code, int32_t value);

    // After SYN_DROPPED or a disconnect: forget held keys and modifiers.
    void reset();

    bool shift() const { return shift_l_ || shift_r_; }

private:
    std::optional<KeyEvent> translate(uint16_t code) const;
    bool builtin_;
    bool shift_l_ = false, shift_r_ = false, caps_ = false;
    std::map<uint16_t, KeyEvent> held_;
};

// The built-in keyboard's symbol for an event code (0 if none).
char builtin_symbol(uint16_t code);

}  // namespace tzapp
