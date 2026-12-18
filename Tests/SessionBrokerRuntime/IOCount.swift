/// Checks a count returned by read(2) or write(2) before it reaches a slice
/// or an offset. A negative count (an error), or one larger than the space
/// that was offered, is never used as an index: the caller treats it as a
/// failure instead of trapping on an out-of-range slice.
enum IOCount {
    /// The count when 0 <= count <= offered; nil otherwise.
    static func checked(_ count: Int, offered: Int) -> Int? {
        count >= 0 && count <= offered ? count : nil
    }
}
