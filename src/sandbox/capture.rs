//! Bounded capture of a command's output: keep the head and the tail (the
//! start explains the setup, the end usually holds the error), count the
//! rest. Memory use is fixed no matter how much a command prints.

use std::collections::VecDeque;

use tokio::io::{AsyncRead, AsyncReadExt};

pub struct CappedOutput {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    head_max: usize,
    tail_max: usize,
    total: u64,
}

impl CappedOutput {
    pub fn new(head_max: usize, tail_max: usize) -> Self {
        Self {
            head: Vec::new(),
            tail: VecDeque::new(),
            head_max,
            tail_max,
            total: 0,
        }
    }

    pub fn push(&mut self, mut bytes: &[u8]) {
        self.total += bytes.len() as u64;
        if self.head.len() < self.head_max {
            let take = (self.head_max - self.head.len()).min(bytes.len());
            self.head.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
        }
        if bytes.is_empty() || self.tail_max == 0 {
            return;
        }
        if bytes.len() >= self.tail_max {
            self.tail.clear();
            self.tail.extend(&bytes[bytes.len() - self.tail_max..]);
            return;
        }
        let overflow = (self.tail.len() + bytes.len()).saturating_sub(self.tail_max);
        self.tail.drain(..overflow);
        self.tail.extend(bytes);
    }

    /// Lossy UTF-8 text with a marker where bytes were dropped.
    pub fn into_string(self) -> String {
        let kept = (self.head.len() + self.tail.len()) as u64;
        let omitted = self.total - kept;
        let mut s = String::from_utf8_lossy(&self.head).into_owned();
        if omitted > 0 {
            s.push_str(&format!(
                "\n\n[... {omitted} bytes of output omitted ...]\n\n"
            ));
        }
        let tail: Vec<u8> = self.tail.into_iter().collect();
        s.push_str(&String::from_utf8_lossy(&tail));
        s
    }
}

/// Read a stream to its end into a capped buffer.
pub async fn read_capped<R: AsyncRead + Unpin>(
    mut reader: R,
    head: usize,
    tail: usize,
) -> CappedOutput {
    let mut out = CappedOutput::new(head, tail);
    let mut chunk = vec![0u8; 32 * 1024];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => out.push(&chunk[..n]),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_output_is_kept_whole() {
        let mut o = CappedOutput::new(10, 10);
        o.push(b"hello ");
        o.push(b"world");
        assert_eq!(o.into_string(), "hello world");
    }

    #[test]
    fn long_output_keeps_head_and_tail() {
        let mut o = CappedOutput::new(4, 4);
        for _ in 0..100 {
            o.push(b"abcdefgh");
        }
        o.push(b"WXYZ");
        let s = o.into_string();
        assert!(s.starts_with("abcd"));
        assert!(s.ends_with("WXYZ"));
        assert!(s.contains("796 bytes of output omitted"));
    }

    #[test]
    fn a_split_multibyte_character_does_not_panic() {
        let mut o = CappedOutput::new(1, 1);
        o.push("éé".as_bytes());
        let s = o.into_string();
        assert!(s.contains("omitted"));
    }

    #[tokio::test]
    async fn reads_a_stream() {
        let data: &[u8] = b"0123456789";
        let o = read_capped(data, 2, 2).await;
        assert_eq!(
            o.into_string(),
            "01\n\n[... 6 bytes of output omitted ...]\n\n89"
        );
    }
}
