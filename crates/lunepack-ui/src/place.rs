//! Where the window goes: the centre of its monitor, in physical pixels. Pure, so the arithmetic
//! is tested without a display.

/// The top-left of an outer rectangle of `outer` centred on the monitor at `monitor_pos` with
/// `monitor_size`, per axis `pos + (monitor - outer) / 2` in `i64` (no overflow; the odd pixel
/// rounds toward the top-left). An outer size larger than the monitor on an axis keeps the
/// monitor's origin on that axis, so the top-left stays on screen. A monitor left of or above the
/// primary has a negative origin and works the same.
pub(crate) fn centred(
    monitor_pos: (i32, i32),
    monitor_size: (u32, u32),
    outer: (u32, u32),
) -> (i32, i32) {
    (
        axis(monitor_pos.0, monitor_size.0, outer.0),
        axis(monitor_pos.1, monitor_size.1, outer.1),
    )
}

fn axis(pos: i32, monitor: u32, outer: u32) -> i32 {
    let room = i64::from(monitor) - i64::from(outer);
    if room <= 0 {
        return pos;
    }
    // `room / 2` is at most `u32::MAX / 2` and `pos` an `i32`: the sum stays inside `i64`, and
    // inside `i32` for any monitor a display server reports; clamp anyway.
    let at = i64::from(pos) + room / 2;
    at.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

#[cfg(test)]
mod tests {
    use super::centred;

    #[test]
    fn centres_on_a_primary_monitor() {
        assert_eq!(centred((0, 0), (1920, 1080), (560, 360)), (680, 360));
        assert_eq!(centred((0, 0), (1920, 1080), (440, 180)), (740, 450));
    }

    #[test]
    fn centres_on_a_monitor_left_of_the_primary_at_150_percent() {
        assert_eq!(centred((-2880, 0), (2880, 1620), (840, 540)), (-1860, 540));
    }

    #[test]
    fn an_outer_size_larger_than_the_monitor_keeps_the_origin() {
        assert_eq!(centred((100, -50), (400, 300), (500, 100)), (100, 50));
        assert_eq!(centred((100, -50), (400, 300), (400, 400)), (100, -50));
        assert_eq!(centred((7, 9), (10, 10), (11, 11)), (7, 9));
    }

    #[test]
    fn an_odd_remainder_rounds_toward_the_top_left() {
        assert_eq!(centred((0, 0), (101, 101), (50, 50)), (25, 25));
        assert_eq!(centred((-101, -101), (101, 101), (50, 50)), (-76, -76));
    }

    #[test]
    fn extreme_values_do_not_overflow() {
        assert_eq!(
            centred((i32::MAX, i32::MIN), (u32::MAX, u32::MAX), (1, 1)),
            (i32::MAX, -1)
        );
    }
}
