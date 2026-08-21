//! NDJSON stdio. Lifted from CerebroCortex-RS (stdout sacred; tracing → stderr).

use serde_json::Value;
use tokio::io::{
    stdin, stdout, AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader,
};

const MAX_FRAME_BYTES: u64 = 4 * 1024 * 1024;

pub enum Frame {
    Value(Value),
    Eof,
    ParseError,
    Oversized { bytes: u64 },
}

pub async fn read_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: u64,
) -> std::io::Result<Frame> {
    let mut line = String::new();
    let n = {
        let mut limited = reader.take(max_bytes);
        let n = limited.read_line(&mut line).await?;
        n as u64
    };
    if n == 0 {
        return Ok(Frame::Eof);
    }
    if n >= max_bytes && !line.ends_with('\n') {
        let mut drained = n;
        loop {
            let buf = reader.fill_buf().await?;
            if buf.is_empty() {
                break;
            }
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                drained += (pos + 1) as u64;
                reader.consume(pos + 1);
                break;
            }
            let len = buf.len();
            drained += len as u64;
            reader.consume(len);
        }
        return Ok(Frame::Oversized { bytes: drained });
    }
    match serde_json::from_str(line.trim()) {
        Ok(v) => Ok(Frame::Value(v)),
        Err(_) => Ok(Frame::ParseError),
    }
}

pub struct StdioTransport {
    reader: BufReader<tokio::io::Stdin>,
    writer: tokio::io::Stdout,
}

impl StdioTransport {
    pub fn new() -> Self {
        Self {
            reader: BufReader::new(stdin()),
            writer: stdout(),
        }
    }

    pub async fn read(&mut self) -> std::io::Result<Frame> {
        read_frame(&mut self.reader, MAX_FRAME_BYTES).await
    }

    pub async fn write(&mut self, value: &Value) -> std::io::Result<()> {
        let mut buf = serde_json::to_string(value).unwrap_or_else(|_| "{}".into());
        buf.push('\n');
        self.writer.write_all(buf.as_bytes()).await?;
        self.writer.flush().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn oversized_frame_drained() {
        let big = "x".repeat(100);
        let input = format!("{big}\n{{\"ok\":true}}\n");
        let mut reader = tokio::io::BufReader::new(Cursor::new(input.into_bytes()));
        match read_frame(&mut reader, 32).await.unwrap() {
            Frame::Oversized { bytes } => assert_eq!(bytes, 101),
            _ => panic!("expected Oversized"),
        }
        match read_frame(&mut reader, 32).await.unwrap() {
            Frame::Value(v) => assert_eq!(v["ok"], true),
            _ => panic!("next frame"),
        }
    }
}
