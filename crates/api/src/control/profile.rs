use concord_engine::ops;
use concord_proto::ApiError;
use concord_proto::types::*;
use serde_json::{Map, Value};

use super::{Control, core_error};
use crate::convert;

fn mappings(values: Vec<Value>, field: &str) -> Result<Vec<Map<String, Value>>, ApiError> {
    values
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            convert::value_to_object(value).ok_or_else(|| {
                ApiError::invalid_field(format!("{field}[{index}]"), "a proxy must be a mapping")
            })
        })
        .collect()
}

fn issues(found: Vec<concord_engine::ValidationIssue>) -> IssueList {
    IssueList {
        issues: found
            .into_iter()
            .map(|issue| IndexedIssue {
                index: u32::try_from(issue.index).unwrap_or(u32::MAX),
                message: issue.message,
            })
            .collect(),
    }
}

impl Control {
    pub(super) async fn validate_proxies(
        &self,
        params: ValidateProxiesParams,
    ) -> Result<IssueList, ApiError> {
        let proxies = mappings(params.proxies, "proxies")?;
        let found = self.engine.validate_proxies(proxies).await;
        Ok(issues(found.map_err(core_error)?))
    }

    pub(super) async fn validate_filters(
        &self,
        params: ValidateFiltersParams,
    ) -> Result<IssueList, ApiError> {
        Ok(issues(ops::validate_filters(&params.filters)))
    }

    pub(super) async fn convert_encode_links(
        &self,
        params: EncodeLinksParams,
    ) -> Result<LinkList, ApiError> {
        let proxies = mappings(params.proxies, "proxies")?;
        Ok(LinkList {
            links: ops::encode_share_links(&proxies),
        })
    }

    pub(super) async fn age_generate(
        &self,
        params: AgeGenerateParams,
    ) -> Result<AgeKeyPair, ApiError> {
        let post_quantum = match params.kind.as_str() {
            "x25519" => false,
            "mlkem768-x25519" => true,
            other => {
                return Err(ApiError::invalid_field(
                    "kind",
                    format!("unknown age key kind: {other}"),
                ));
            }
        };
        let (secret_key, public_key) = ops::generate_age_key_pair(post_quantum);
        Ok(AgeKeyPair {
            secret_key,
            public_key,
        })
    }

    pub(super) async fn age_public_keys(
        &self,
        params: AgePublicKeysParams,
    ) -> Result<AgePublicKeys, ApiError> {
        Ok(AgePublicKeys {
            public_keys: ops::age_public_keys(&params.secret_keys)
                .map_err(|err| ApiError::invalid_field("secretKeys", err.to_string()))?,
        })
    }

    pub(super) async fn age_verify_public_keys(
        &self,
        params: AgeVerifyPublicKeysParams,
    ) -> Result<AgeVerifyResult, ApiError> {
        Ok(AgeVerifyResult {
            valid: ops::verify_age_public_keys(&params.public_keys),
        })
    }

    pub(super) async fn convert_decode_links(
        &self,
        params: DecodeLinksParams,
    ) -> Result<DecodedLinks, ApiError> {
        Ok(DecodedLinks {
            results: ops::decode_share_links(&params.lines)
                .into_iter()
                .map(|line| line.into_iter().map(Value::Object).collect())
                .collect(),
        })
    }
}
