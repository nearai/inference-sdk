//! A client selects a verified session for each attempt. A standalone call
//! reuses the transport and optional routing key supplied by its caller.
use super::*;
use crate::{
    deployment::Session,
    transport::{retry::Attempt, Transport},
};

pub(super) enum Route {
    Client(Arc<Sessions>),
    Standalone {
        transport: Box<Transport>,
        model_key: Option<ModelKey>,
    },
}

pub(super) struct Target<'a> {
    connection: Connection<'a>,
    pub model_key: Option<ModelKey>,
}

enum Connection<'a> {
    Verified {
        sessions: &'a Sessions,
        session: Arc<Session>,
    },
    Supplied(&'a Transport),
}

impl Route {
    pub(super) async fn select(
        &self,
        model: &str,
        plan: &InferencePlan,
    ) -> Result<Target<'_>, InferenceError> {
        let (connection, model_key) = match self {
            Self::Client(sessions) => {
                let session = sessions.for_request(model, plan.pin_model_key).await?;
                let key = if plan.pin_model_key {
                    session.model_key()
                } else {
                    None
                };
                (Connection::Verified { sessions, session }, key)
            }
            Self::Standalone {
                transport,
                model_key,
            } => {
                let key = if plan.pin_model_key {
                    model_key.clone()
                } else {
                    None
                };
                (Connection::Supplied(transport), key)
            }
        };
        Ok(Target {
            connection,
            model_key,
        })
    }
}

impl Target<'_> {
    pub(super) async fn send(
        &self,
        request: reqwest::Request,
        resource: ApiResource,
        attempt: &mut Attempt,
    ) -> Result<InferenceResponse, InferenceError> {
        match &self.connection {
            Connection::Supplied(transport) => {
                transport.send_attempt(request, resource, attempt).await
            }
            Connection::Verified { session, .. } => {
                session.check_pin()?;
                let result = session
                    .transport
                    .send_attempt(request, resource, attempt)
                    .await;
                if let Err(error) = session.check_pin() {
                    attempt.delay = None;
                    return Err(error.into());
                }
                result
            }
        }
    }

    pub(super) fn can_retire_key(&self) -> bool {
        matches!(self.connection, Connection::Verified { .. }) && self.model_key.is_some()
    }

    pub(super) async fn retire_key(&self, model: &str) {
        if let Connection::Verified { sessions, session } = &self.connection {
            sessions.reject_key(model, session).await;
        }
    }

    pub(super) fn into_receipt(self) -> (Option<Arc<Session>>, Option<ModelKey>) {
        let session = match self.connection {
            Connection::Verified { session, .. } => Some(session),
            Connection::Supplied(_) => None,
        };
        (session, self.model_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::deployments::tests::empty_session;
    use std::sync::atomic::Ordering;
    use tokio::{io::AsyncReadExt, net::TcpListener};

    #[tokio::test]
    async fn a_failed_session_pin_cancels_a_pending_transport_retry() {
        let session = Arc::new(empty_session());
        let sessions = Sessions::new(Arc::default());
        let target = Target {
            connection: Connection::Verified {
                sessions: &sessions,
                session: session.clone(),
            },
            model_key: None,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let request = reqwest::Client::new().post(url).body("{}").build().unwrap();
        let mut attempt = Attempt::default();
        let send = target.send(request, ApiResource::Completion, &mut attempt);
        let disconnect = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.read_exact(&mut [0; 1]).await.unwrap();
            // Another request on this session has just rejected the TLS pin.
            session.pin_failed.store(true, Ordering::Release);
        };
        let (response, ()) = tokio::join!(send, disconnect);
        assert!(matches!(
            response,
            Err(InferenceError::Verification(
                VerificationError::SpkiFingerprintMismatch
            ))
        ));
        assert!(attempt.delay.is_none());
    }
}
