//! Application readiness for deterministic HTTP fixtures, beyond Docker's TCP proxy.
use std::io::{Error, ErrorKind};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub async fn artifact(url: &str, path: &str) -> String {
    let address = url.strip_prefix("http://").expect("HTTP fixture URL");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let reply = loop {
        let attempt = tokio::time::timeout(Duration::from_secs(1), async {
            let mut stream = TcpStream::connect(address).await?;
            stream
                .write_all(format!("GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n").as_bytes())
                .await?;
            let mut reply = String::new();
            stream.take(64 * 1024).read_to_string(&mut reply).await?;
            Ok::<_, Error>(reply)
        })
        .await;
        match attempt {
            Ok(Ok(reply)) if !reply.is_empty() => break reply,
            Ok(Err(error))
                if !matches!(
                    error.kind(),
                    ErrorKind::ConnectionRefused
                        | ErrorKind::ConnectionReset
                        | ErrorKind::BrokenPipe
                        | ErrorKind::UnexpectedEof
                        | ErrorKind::TimedOut
                        | ErrorKind::WouldBlock
                ) =>
            {
                panic!("HTTP fixture read failed: {error}")
            }
            _ => {}
        }
        // Docker's published port can accept TCP before the application accepts
        // HTTP. Retry only transport startup, never a wrong status or answer.
        assert!(
            tokio::time::Instant::now() < deadline,
            "fixture never answered HTTP after TCP readiness"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(
        reply.starts_with("HTTP/1.0 200") || reply.starts_with("HTTP/1.1 200"),
        "unexpected fixture response: {reply:?}"
    );
    reply
        .split_once("\r\n\r\n")
        .expect("HTTP header terminator")
        .1
        .trim()
        .to_owned()
}
