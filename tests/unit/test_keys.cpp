#include <fcntl.h>
#include <linux/input.h>
#include <unistd.h>

#include <deque>

#include "input.hpp"
#include "keys.hpp"
#include "tz_test.hpp"

using namespace tzapp;

namespace {
KeyEvent press(KeyDecoder& d, uint16_t code) {
    auto e = d.feed(code, 1);
    return e ? *e : KeyEvent{};
}
}  // namespace

TEST(keys_letters_shift_and_release) {
    KeyDecoder d(false);
    CHECK_EQ(press(d, KEY_A).ch, 'a');
    d.feed(KEY_LEFTSHIFT, 1);
    auto up = press(d, KEY_B);
    CHECK_EQ(up.ch, 'B');
    d.feed(KEY_LEFTSHIFT, 0);
    // The release reports what the key meant when it was pressed.
    auto rel = d.feed(KEY_B, 0);
    REQUIRE(rel.has_value());
    CHECK(!rel->pressed);
    CHECK_EQ(rel->ch, 'B');
    CHECK_EQ(press(d, KEY_1).ch, '1');
    CHECK_EQ(press(d, KEY_DOT).ch, '.');
    CHECK(!d.feed(KEY_C, 0).has_value());  // never pressed
}

TEST(keys_fn_layer_is_never_text) {
    KeyDecoder d(true);
    CHECK(press(d, KEY_UP).key == Key::Up);
    CHECK(press(d, KEY_DOWN).key == Key::Down);
    CHECK(press(d, KEY_HOME).key == Key::Home);
    CHECK(press(d, KEY_END).key == Key::End);
    CHECK(press(d, KEY_DELETE).key == Key::Delete);
    CHECK(press(d, KEY_HELP).key == Key::Help);
    CHECK(press(d, KEY_SYSRQ).key == Key::Screenshot);
    CHECK(!d.feed(KEY_VOLUMEUP, 1).has_value());  // unbound: consumed
    CHECK(!d.feed(KEY_F9, 1).has_value());
}

// The 32 symbols of the built-in keyboard (docs/05-keyboard.md in the
// Cardputer Zero guide, matching the launcher's cp0_keyboard_keymap.c).
TEST(keys_builtin_symbol_layer) {
    const struct { uint16_t code; char ch; } table[] = {
        {26, '!'}, {27, '@'}, {39, '#'}, {40, '$'}, {41, '%'}, {43, '^'}, {51, '&'}, {52, '*'},
        {53, '('}, {94, ')'}, {55, '~'}, {69, '`'}, {70, '_'}, {71, '-'}, {72, '+'}, {73, '='},
        {74, '['}, {75, ']'}, {76, '{'}, {77, '}'}, {79, ';'}, {80, ':'}, {81, '\''}, {82, '"'},
        {83, '<'}, {85, '>'}, {86, '\\'}, {89, '|'}, {90, ','}, {91, '.'}, {92, '/'}, {93, '?'},
    };
    KeyDecoder d(true);
    for (const auto& t : table) {
        auto e = d.feed(t.code, 1);
        REQUIRE(e.has_value());
        CHECK_EQ(e->ch, t.ch);
        d.feed(t.code, 0);
    }
    // Held Shift does not apply the layer twice.
    d.feed(KEY_LEFTSHIFT, 1);
    CHECK_EQ(press(d, 92).ch, '/');
    d.feed(KEY_LEFTSHIFT, 0);
    // On a USB keyboard code 26 is '['.
    KeyDecoder usb(false);
    CHECK_EQ(press(usb, 26).ch, '[');
    CHECK_EQ(press(usb, 52).ch, '.');
}

TEST(keys_dpad_outside_text_entry) {
    auto f = KeyEvent::chr('f');
    CHECK(apply_dpad(f, false).key == Key::Up);
    CHECK(apply_dpad(KeyEvent::chr('x'), false).key == Key::Down);
    CHECK(apply_dpad(KeyEvent::chr('z'), false).key == Key::Left);
    CHECK(apply_dpad(KeyEvent::chr('c'), false).key == Key::Right);
    CHECK(apply_dpad(f, true).key == Key::Char);              // typing in a field
    CHECK(apply_dpad(KeyEvent::chr('F'), false).key == Key::Char);  // only bare keys
    CHECK(apply_dpad(KeyEvent::chr('s'), false).key == Key::Char);
}

TEST(keys_repeat_and_reset) {
    KeyDecoder d(false);
    press(d, KEY_DOWN);
    auto r = d.feed(KEY_DOWN, 2);
    REQUIRE(r.has_value());
    CHECK(r->repeat);
    d.reset();
    CHECK(!d.feed(KEY_DOWN, 0).has_value());  // stale release after SYN_DROPPED
}

TEST(keys_evdev_reader_over_pipe) {
    int fds[2];
    REQUIRE(pipe2(fds, O_NONBLOCK | O_CLOEXEC) == 0);
    KeyboardInput in;
    in.add_fd(fds[0], true);
    auto ev = [&](uint16_t type, uint16_t code, int32_t value) {
        input_event e{};
        e.type = type;
        e.code = code;
        e.value = value;
        CHECK(write(fds[1], &e, sizeof(e)) == ssize_t(sizeof(e)));
    };
    ev(EV_KEY, KEY_H, 1);
    ev(EV_SYN, SYN_REPORT, 0);
    ev(EV_KEY, KEY_H, 0);
    ev(EV_KEY, 92, 1);  // built-in Sym layer '/'
    ev(EV_SYN, SYN_DROPPED, 0);
    ev(EV_KEY, KEY_Q, 1);  // lost: dropped until SYN_REPORT
    ev(EV_SYN, SYN_REPORT, 0);
    ev(EV_KEY, KEY_ENTER, 1);
    std::deque<KeyEvent> out;
    in.poll(out);
    REQUIRE(out.size() == 4);
    CHECK_EQ(out[0].ch, 'h');
    CHECK(!out[1].pressed);
    CHECK_EQ(out[2].ch, '/');
    CHECK(out[3].key == Key::Enter);
    close(fds[1]);
    out.clear();
    in.poll(out);  // EOF: reader goes inert
    in.poll(out);
    CHECK(out.empty());
}
