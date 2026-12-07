#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

pub const MAX_BULK_RECIPIENTS: usize = 250;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BulkRecipient {
    pub name: String,
    pub email: String,
    #[serde(default = "default_role")]
    pub role: String,
}

fn default_role() -> String {
    "Signer".to_string()
}

/// Parse a CSV payload with columns `name,email[,role]` into bulk recipients.
pub fn parse_bulk_csv(csv_data: &str) -> Result<Vec<BulkRecipient>> {
    let mut reader = csv::ReaderBuilder::new()
        .trim(csv::Trim::All)
        .from_reader(csv_data.as_bytes());

    let mut recipients = Vec::new();
    for row in reader.deserialize::<BulkRecipient>() {
        if recipients.len() >= MAX_BULK_RECIPIENTS {
            return Err(CoreError::Validation(format!(
                "CSV exceeds maximum of {MAX_BULK_RECIPIENTS} recipients"
            )));
        }
        let rec = row?;
        if rec.name.is_empty() || !rec.email.contains('@') {
            return Err(CoreError::Validation(format!(
                "invalid recipient row: name='{}', email='{}'",
                rec.name, rec.email
            )));
        }
        recipients.push(rec);
    }
    if recipients.is_empty() {
        return Err(CoreError::Validation(
            "CSV contains no recipients".to_string(),
        ));
    }
    Ok(recipients)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_csv() {
        let csv = "name,email,role\nJane Doe,jane@clinic.org,Patient\nJohn Smith,john@clinic.org,Provider\n";
        let rows = parse_bulk_csv(csv).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "Jane Doe");
        assert_eq!(rows[1].role, "Provider");
    }

    #[test]
    fn rejects_csv_exceeding_max_recipients() {
        let mut csv = String::from("name,email,role\n");
        for i in 0..=MAX_BULK_RECIPIENTS {
            csv.push_str(&format!("User {i},user{i}@example.com,Signer\n"));
        }
        let err = parse_bulk_csv(&csv).unwrap_err();
        assert!(matches!(err, CoreError::Validation(_)));
    }
}
