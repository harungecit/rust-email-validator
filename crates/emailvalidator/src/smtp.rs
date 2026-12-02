//! SMTP mailbox verification (`RCPT TO` probing) and catch-all detection.
//!
//! Many providers accept every recipient, greylist, or block port 25 from cloud hosts, so
//! a failed verification is a weak signal. Use it as a hint, not a gate.

use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::dns::{DnsResolver, MxHost};

/// The outcome of probing one mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtpOutcome {
    /// A server accepted the recipient (2xx).
    Accepted,
    /// A server rejected the recipient permanently (5xx).
    Rejected {
        /// The reply code.
        code: u16,
        /// The reply text.
        message: String,
    },
    /// No server gave a definite answer: connection failures, timeouts, temporary (4xx)
    /// replies, or no mail exchanger at all.
    Unknown {
        /// What went wrong with the last host tried.
        reason: String,
    },
}

impl SmtpOutcome {
    /// Whether the recipient was accepted.
    #[must_use]
    pub const fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// SMTP settings, taken from the [`Config`](crate::Config).
#[derive(Debug, Clone)]
pub struct SmtpVerifier {
    /// Connection and per-reply timeout.
    pub timeout: Duration,
    /// The port, 25.
    pub port: u16,
    /// The `MAIL FROM` address.
    pub from_email: String,
    /// The `EHLO` name.
    pub from_domain: String,
}

impl SmtpVerifier {
    /// Builds a verifier from the configuration.
    #[must_use]
    pub fn from_config(config: &crate::Config) -> Self {
        Self {
            timeout: config.smtp_timeout,
            port: config.smtp_port,
            from_email: config.smtp_from_email.clone(),
            from_domain: config.smtp_from_domain.clone().unwrap_or_else(hostname),
        }
    }

    /// Probes `email` on the domain's mail exchangers, in preference order, falling back to
    /// the domain itself when it has an address but no MX records.
    pub async fn verify(&self, email: &str, resolver: &dyn DnsResolver) -> SmtpOutcome {
        let Some(domain) = email.rfind('@').map(|at| email[at + 1..].to_lowercase()) else {
            return SmtpOutcome::Unknown {
                reason: "Invalid email format".into(),
            };
        };

        let hosts = match resolver.mx_hosts(&domain).await {
            Ok(hosts) if !hosts.is_empty() => hosts,
            Ok(_) => match resolver.has_address(&domain).await {
                Ok(true) => vec![MxHost {
                    preference: 0,
                    exchange: domain.clone(),
                }],
                _ => {
                    return SmtpOutcome::Unknown {
                        reason: "No MX records found".into(),
                    };
                }
            },
            Err(error) => {
                return SmtpOutcome::Unknown {
                    reason: error.to_string(),
                };
            }
        };

        let mut last = SmtpOutcome::Unknown {
            reason: "No MX records found".into(),
        };
        for host in hosts.iter().filter(|h| !h.exchange.is_empty()) {
            match self.probe(&host.exchange, email).await {
                Ok(outcome @ (SmtpOutcome::Accepted | SmtpOutcome::Rejected { .. })) => return outcome,
                Ok(outcome) => last = outcome,
                Err(reason) => {
                    last = SmtpOutcome::Unknown {
                        reason: format!("{}: {reason}", host.exchange),
                    }
                }
            }
        }
        last
    }

    async fn probe(&self, host: &str, email: &str) -> Result<SmtpOutcome, String> {
        let stream = timeout(self.timeout, TcpStream::connect((host, self.port)))
            .await
            .map_err(|_| "connection timed out".to_owned())?
            .map_err(|e| e.to_string())?;

        let (read, mut write) = stream.into_split();
        let mut reader = BufReader::new(read);

        self.expect(&mut reader, 220).await?;

        self.send(&mut write, &format!("EHLO {}", self.from_domain)).await?;
        if self.reply(&mut reader).await?.0 != 250 {
            self.send(&mut write, &format!("HELO {}", self.from_domain)).await?;
            self.expect(&mut reader, 250).await?;
        }

        self.send(&mut write, &format!("MAIL FROM:<{}>", self.from_email))
            .await?;
        self.expect(&mut reader, 250).await?;

        self.send(&mut write, &format!("RCPT TO:<{email}>")).await?;
        let (code, message) = self.reply(&mut reader).await?;

        let _ = self.send(&mut write, "QUIT").await;

        Ok(match code {
            200..=299 => SmtpOutcome::Accepted,
            500..=599 => SmtpOutcome::Rejected { code, message },
            _ => SmtpOutcome::Unknown {
                reason: format!("{code} {message}"),
            },
        })
    }

    async fn send(&self, write: &mut tokio::net::tcp::OwnedWriteHalf, command: &str) -> Result<(), String> {
        timeout(self.timeout, write.write_all(format!("{command}\r\n").as_bytes()))
            .await
            .map_err(|_| "write timed out".to_owned())?
            .map_err(|e| e.to_string())
    }

    /// Reads a (possibly multi-line) reply: lines are `250-...` until `250 ...`.
    async fn reply(&self, reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> Result<(u16, String), String> {
        let mut message = String::new();
        loop {
            let mut line = String::new();
            let read = timeout(self.timeout, reader.read_line(&mut line))
                .await
                .map_err(|_| "read timed out".to_owned())?
                .map_err(|e| e.to_string())?;
            if read == 0 {
                return Err("connection closed".into());
            }
            if line.len() > 1024 {
                return Err("reply line too long".into());
            }

            let code = line
                .get(..3)
                .and_then(|c| c.parse::<u16>().ok())
                .ok_or("malformed reply")?;
            message.push_str(line.get(4..).unwrap_or_default().trim_end());

            if line.as_bytes().get(3) != Some(&b'-') {
                return Ok((code, message));
            }
            message.push(' ');
        }
    }

    async fn expect(
        &self,
        reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
        expected: u16,
    ) -> Result<(), String> {
        let (code, message) = self.reply(reader).await?;
        if code == expected {
            Ok(())
        } else {
            Err(format!("expected {expected}, got {code} {message}"))
        }
    }
}

/// A local part that almost certainly doesn't exist, for catch-all probing.
#[must_use]
pub fn random_local_part() -> String {
    use std::hash::{BuildHasher, Hasher};

    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default(),
    );
    format!("nonexistent_{:016x}", hasher.finish())
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::StaticResolver;
    use tokio::net::TcpListener;

    /// A tiny SMTP server that accepts `ok@` and rejects everything else.
    async fn server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let (read, mut write) = stream.into_split();
                    let mut lines = BufReader::new(read).lines();
                    write.write_all(b"220 test ESMTP\r\n").await.unwrap();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let reply: &[u8] = if line.starts_with("EHLO") {
                            b"250-test\r\n250 SIZE 1000\r\n"
                        } else if line.starts_with("MAIL") || line.starts_with("RCPT TO:<ok@") {
                            b"250 ok\r\n"
                        } else if line.starts_with("RCPT") {
                            b"550 5.1.1 no such user\r\n"
                        } else {
                            b"221 bye\r\n"
                        };
                        write.write_all(reply).await.unwrap();
                    }
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn verifies_mailboxes() {
        let port = server().await;
        let verifier = SmtpVerifier {
            timeout: Duration::from_secs(2),
            port,
            from_email: "verify@example.com".into(),
            from_domain: "localhost".into(),
        };
        let resolver = StaticResolver::new().with_mx("example.test", ["127.0.0.1"]);

        assert!(verifier.verify("ok@example.test", &resolver).await.is_accepted());
        assert!(matches!(
            verifier.verify("nobody@example.test", &resolver).await,
            SmtpOutcome::Rejected { code: 550, .. }
        ));
        assert!(matches!(
            verifier.verify("x@nomx.test", &resolver).await,
            SmtpOutcome::Unknown { .. }
        ));
    }
}
