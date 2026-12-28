use super::*;
use crate::model::{Card, EntryType, Identity, Login};

/// Shaped like a real `bitwarden_export_*.json` (unencrypted).
const JSON: &str = r#"{
  "encrypted": false,
  "folders": [
    { "id": "f-work", "name": "Work/Servers" },
    { "id": "f-home", "name": "Home" }
  ],
  "items": [
    {
      "id": "1", "organizationId": null, "folderId": "f-work", "type": 1, "reprompt": 0,
      "name": "GitHub", "notes": "personal account", "favorite": true,
      "fields": [
        { "name": "PIN", "value": "1234", "type": 1, "linkedId": null },
        { "name": "Plan", "value": "pro", "type": 0, "linkedId": null },
        { "name": "Is admin", "value": "true", "type": 2, "linkedId": null },
        { "name": "Linked", "value": null, "type": 3, "linkedId": 100 }
      ],
      "login": {
        "fido2Credentials": [{ "credentialId": "x" }],
        "uris": [{ "match": null, "uri": "https://github.com" }, { "match": null, "uri": "  " }],
        "username": "octocat", "password": "hunter2", "totp": "otpauth://totp/x?secret=ABC"
      },
      "passwordHistory": [{ "lastUsedDate": "2024-01-01T00:00:00.000Z", "password": "old" }],
      "collectionIds": null, "revisionDate": "2024-01-01T00:00:00.000Z"
    },
    {
      "id": "2", "folderId": null, "type": 3, "name": "Visa", "notes": null, "favorite": false,
      "card": { "cardholderName": "Jane Doe", "brand": "Visa", "number": "4111111111111111",
                "expMonth": "7", "expYear": "29", "code": "123" }
    },
    {
      "id": "3", "folderId": "f-home", "type": 4, "name": "Me", "favorite": false,
      "identity": { "title": "Dr", "firstName": "Jane", "middleName": null, "lastName": "Doe",
        "address1": "1 Main St", "address2": null, "address3": "Flat 2", "city": "Springfield",
        "state": "IL", "postalCode": "62701", "country": "US", "company": "Acme",
        "email": "jane@example.com", "phone": "555", "ssn": "123-45-6789", "username": "jdoe",
        "passportNumber": "P123", "licenseNumber": "L456" }
    },
    { "id": "4", "type": 2, "name": "Wifi note", "notes": "secret", "secureNote": { "type": 0 } },
    { "id": "5", "type": 5, "name": "Server key", "sshKey": {} },
    { "id": "6", "type": 1, "name": "Old", "deletedDate": "2024-02-02T00:00:00.000Z",
      "login": { "username": "u", "password": "p" } },
    { "id": "7", "type": 9, "name": "Future type" }
  ]
}"#;

const CSV: &str = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\r\n\
Work/Servers,1,login,GitHub,\"multi\nline notes\",\"PIN: 1234\nPlan: pro\",0,\"https://github.com,https://gist.github.com\",octocat,\"hun,ter\"\"2\",JBSWY3DP\r\n\
,,login,No folder,,,0,,,,\r\n\
Home,,note,Wifi,secret,,0,,,,\r\n";

fn entries(vault: &Vault) -> Vec<&crate::model::Entry> {
    vault.entries().collect()
}

fn by_title<'a>(vault: &'a Vault, title: &str) -> &'a crate::model::Entry {
    vault
        .entries()
        .find(|e| e.content().title == title)
        .unwrap()
}

fn folder_path_of(vault: &Vault, entry: &crate::model::Entry) -> Vec<String> {
    let mut path = Vec::new();
    let mut next = entry.folder_id();
    while let Some(id) = next {
        let f = vault.folder(id).unwrap();
        path.insert(0, f.name().to_owned());
        next = f.parent_id();
    }
    path
}

#[test]
fn json_preview() {
    let plan = parse_bitwarden(JSON.as_bytes()).unwrap();
    let summary = plan.summary(&Vault::new());
    assert_eq!(summary.source, "Bitwarden (JSON)");
    assert_eq!(
        (summary.logins, summary.cards, summary.identities),
        (1, 1, 1)
    );
    assert_eq!(summary.new_folders, 3, "Work, Work/Servers, Home");
    let skipped: Vec<_> = summary
        .skipped
        .iter()
        .map(|s| (s.name.as_str(), s.reason))
        .collect();
    assert_eq!(
        skipped,
        [
            ("Wifi note", SkipReason::SecureNote),
            ("Server key", SkipReason::SshKey),
            ("Old", SkipReason::Deleted),
            ("Future type", SkipReason::UnknownType),
        ]
    );
    assert_eq!(
        summary.notes,
        ImportNotes {
            totp_as_custom_field: 1,
            passkeys_dropped: 1,
            password_history_dropped: 1,
            linked_fields_dropped: 1,
        }
    );
}

#[test]
fn json_apply_maps_every_field() {
    let mut vault = Vault::new();
    let added = parse_bitwarden(JSON.as_bytes())
        .unwrap()
        .apply(&mut vault, 7)
        .unwrap();
    assert_eq!(added, 3);
    assert_eq!(entries(&vault).len(), 3);

    let gh = by_title(&vault, "GitHub");
    assert_eq!(folder_path_of(&vault, gh), ["Work", "Servers"]);
    assert!(gh.content().favorite);
    assert_eq!(gh.content().notes.expose(), "personal account");
    assert_eq!(gh.created_at(), 7);
    let EntryKind::Login(Login {
        username,
        password,
        urls,
    }) = &gh.content().kind
    else {
        panic!("not a login")
    };
    assert_eq!(
        (username.as_str(), password.expose()),
        ("octocat", "hunter2")
    );
    assert_eq!(urls, &["https://github.com"]);
    let fields: Vec<_> = gh
        .content()
        .custom_fields
        .iter()
        .map(|f| (f.name.as_str(), f.value.expose(), f.is_secret))
        .collect();
    assert_eq!(
        fields,
        [
            ("TOTP", "otpauth://totp/x?secret=ABC", true),
            ("PIN", "1234", true),
            ("Plan", "pro", false),
            ("Is admin", "true", false),
        ]
    );

    let visa = by_title(&vault, "Visa");
    assert_eq!(visa.folder_id(), None);
    let EntryKind::Card(card) = &visa.content().kind else {
        panic!("not a card")
    };
    assert_eq!(
        card,
        &Card {
            cardholder_name: "Jane Doe".into(),
            brand: "Visa".into(),
            number: "4111111111111111".into(),
            exp_month: Some(7),
            exp_year: Some(2029),
            cvv: "123".into(),
            pin: Default::default(),
        }
    );

    let me = by_title(&vault, "Me");
    assert_eq!(folder_path_of(&vault, me), ["Home"]);
    let EntryKind::Identity(id) = &me.content().kind else {
        panic!("not an identity")
    };
    let id: &Identity = id;
    assert_eq!(
        (
            id.honorific.as_str(),
            id.first_name.as_str(),
            id.last_name.as_str()
        ),
        ("Dr", "Jane", "Doe")
    );
    assert_eq!(
        (id.address.region.as_str(), id.address.postal_code.as_str()),
        ("IL", "62701")
    );
    assert_eq!(id.national_id.expose(), "123-45-6789");
    assert_eq!(
        (id.passport_number.expose(), id.license_number.expose()),
        ("P123", "L456")
    );
    let extra: Vec<_> = me
        .content()
        .custom_fields
        .iter()
        .map(|f| (f.name.as_str(), f.value.expose(), f.is_secret))
        .collect();
    assert_eq!(
        extra,
        [
            ("Company", "Acme", false),
            ("Username", "jdoe", false),
            ("Address line 3", "Flat 2", false)
        ]
    );
}

#[test]
fn existing_folders_are_reused() {
    let mut vault = Vault::new();
    let work = vault.create_folder("Work", None).unwrap();
    assert_eq!(
        parse_bitwarden(JSON.as_bytes())
            .unwrap()
            .summary(&vault)
            .new_folders,
        2
    );
    parse_bitwarden(JSON.as_bytes())
        .unwrap()
        .apply(&mut vault, 0)
        .unwrap();
    assert_eq!(
        vault
            .folders()
            .iter()
            .filter(|f| f.name() == "Work")
            .count(),
        1
    );
    let servers = vault
        .folders()
        .iter()
        .find(|f| f.name() == "Servers")
        .unwrap();
    assert_eq!(servers.parent_id(), Some(work));

    // Importing again reuses every folder (entries are duplicated: no dedup).
    assert_eq!(
        parse_bitwarden(JSON.as_bytes())
            .unwrap()
            .summary(&vault)
            .new_folders,
        0
    );
    parse_bitwarden(JSON.as_bytes())
        .unwrap()
        .apply(&mut vault, 0)
        .unwrap();
    assert_eq!(vault.folders().len(), 3);
    assert_eq!(vault.entries().count(), 6);
}

#[test]
fn csv_import() {
    let plan = parse_bitwarden(CSV.as_bytes()).unwrap();
    let summary = plan.summary(&Vault::new());
    assert_eq!(summary.source, "Bitwarden (CSV)");
    assert_eq!(
        (summary.logins, summary.cards, summary.identities),
        (2, 0, 0)
    );
    assert_eq!(summary.new_folders, 2);
    assert_eq!(
        summary.skipped,
        [SkippedItem {
            name: "Wifi".into(),
            reason: SkipReason::SecureNote
        }]
    );
    assert_eq!(summary.notes.totp_as_custom_field, 1);

    let mut vault = Vault::new();
    plan.apply(&mut vault, 0).unwrap();
    let gh = by_title(&vault, "GitHub");
    assert_eq!(folder_path_of(&vault, gh), ["Work", "Servers"]);
    assert!(gh.content().favorite);
    assert_eq!(gh.content().notes.expose(), "multi\nline notes");
    let EntryKind::Login(login) = &gh.content().kind else {
        panic!()
    };
    assert_eq!(login.password.expose(), "hun,ter\"2");
    assert_eq!(
        login.urls,
        ["https://github.com", "https://gist.github.com"]
    );
    let fields: Vec<_> = gh
        .content()
        .custom_fields
        .iter()
        .map(|f| (f.name.as_str(), f.value.expose(), f.is_secret))
        .collect();
    assert_eq!(
        fields,
        [
            ("TOTP", "JBSWY3DP", true),
            ("PIN", "1234", true),
            ("Plan", "pro", true)
        ]
    );

    let plain = by_title(&vault, "No folder");
    assert_eq!(plain.folder_id(), None);
    assert_eq!(plain.content().kind.entry_type(), EntryType::Login);
}

#[test]
fn rejects_encrypted_and_foreign_files() {
    let encrypted =
        r#"{"encrypted": true, "encKeyValidation_DO_NOT_EDIT": "x", "folders": [], "items": []}"#;
    assert_eq!(
        parse_bitwarden(encrypted.as_bytes()).unwrap_err(),
        ImportError::Encrypted
    );
    let protected = r#"{"encrypted": true, "passwordProtected": true, "salt": "x", "data": "y"}"#;
    assert_eq!(
        parse_bitwarden(protected.as_bytes()).unwrap_err(),
        ImportError::Encrypted
    );

    assert_eq!(
        parse_bitwarden(b"{\"hello\": 1}").unwrap_err(),
        ImportError::NotRecognized
    );
    assert_eq!(
        parse_bitwarden(b"name,url\nx,y\n").unwrap_err(),
        ImportError::NotRecognized
    );
    assert_eq!(
        parse_bitwarden(b"").unwrap_err(),
        ImportError::NotRecognized
    );
    assert_eq!(
        parse_bitwarden(&[0xff, 0xfe]).unwrap_err(),
        ImportError::NotUtf8
    );
    let big = vec![b' '; MAX_IMPORT_BYTES + 1];
    assert_eq!(parse_bitwarden(&big).unwrap_err(), ImportError::TooLarge);
}

#[test]
fn errors_never_quote_the_input() {
    // A wrong type right where a secret sits: serde_json's own message
    // would quote "hunter2".
    let bad = r#"{"items": [{"type": "hunter2"}]}"#;
    let err = parse_bitwarden(bad.as_bytes()).unwrap_err();
    assert!(matches!(err, ImportError::Json { line: 1, .. }));
    assert!(!err.to_string().contains("hunter2"));
    assert!(!format!("{err:?}").contains("hunter2"));

    let bad_csv = "type,name,login_password\nlogin,x,\"hunter2\"oops\n";
    let err = parse_bitwarden(bad_csv.as_bytes()).unwrap_err();
    assert!(!err.to_string().contains("hunter2"));
}

#[test]
fn byte_order_mark_is_ignored() {
    let with_bom = format!("\u{feff}{CSV}");
    assert!(parse_bitwarden(with_bom.as_bytes()).is_ok());
}

#[test]
fn dates_and_years() {
    assert_eq!(parse_year("2031"), Some(2031));
    assert_eq!(parse_year(" 31 "), Some(2031));
    assert_eq!(parse_year("abc"), None);
    assert_eq!(parse_year("123"), None);
    assert_eq!(parse_month("12"), Some(12));
    assert_eq!(parse_month("13"), None);
    assert_eq!(parse_month("0"), None);
}

/// A cheap stand-in for the fuzz target (which needs nightly): thousands
/// of mutated copies of the samples must never panic, and anything that
/// parses must apply.
#[test]
fn mutated_inputs_never_panic() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    const BYTES: &[u8] = b"{}[]\",:\n\r\\ 0123abcAZ\xc3\xa9\xff";
    for sample in [JSON.as_bytes(), CSV.as_bytes()] {
        for _ in 0..3000 {
            let mut data = sample.to_vec();
            for _ in 0..(1 + next() % 4) {
                let at = (next() as usize) % data.len().max(1);
                match next() % 4 {
                    0 => data.truncate(at),
                    1 => {
                        data.remove(at.min(data.len().saturating_sub(1)));
                    }
                    2 => data.insert(at, BYTES[(next() as usize) % BYTES.len()]),
                    _ => {
                        if let Some(b) = data.get_mut(at) {
                            *b = BYTES[(next() as usize) % BYTES.len()];
                        }
                    }
                }
                if data.is_empty() {
                    break;
                }
            }
            if let Ok(plan) = parse_bitwarden(&data) {
                let mut vault = Vault::new();
                let _ = plan.summary(&vault);
                plan.apply(&mut vault, 0).unwrap();
            }
        }
    }
}

/// A JSON export with one login in each of these folders.
fn export_with_folders(names: &[String]) -> String {
    let folders: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| serde_json::json!({ "id": i.to_string(), "name": name }))
        .collect();
    let items: Vec<_> = (0..names.len())
        .map(|i| serde_json::json!({ "type": 1, "name": "x", "folderId": i.to_string() }))
        .collect();
    serde_json::json!({ "folders": folders, "items": items }).to_string()
}

#[test]
fn absurd_folder_structures_are_refused() {
    let nested = |depth| vec!["a"; depth].join("/");
    let error =
        |names: &[String]| parse_bitwarden(export_with_folders(names).as_bytes()).unwrap_err();
    assert_eq!(
        error(&[nested(MAX_FOLDER_DEPTH + 1)]),
        ImportError::FoldersTooDeep
    );
    assert_eq!(error(&[nested(2_000)]), ImportError::FoldersTooDeep);
    assert_eq!(
        error(&["a".repeat(MAX_FOLDER_NAME_BYTES + 1)]),
        ImportError::FolderNameTooLong
    );
    let many: Vec<String> = (0..=MAX_FOLDERS).map(|i| i.to_string()).collect();
    assert_eq!(error(&many), ImportError::TooManyFolders);
    let csv = format!(
        "folder,type,name,login_password\n{},login,x,y\n",
        nested(MAX_FOLDER_DEPTH + 1)
    );
    assert_eq!(
        parse_bitwarden(csv.as_bytes()).unwrap_err(),
        ImportError::FoldersTooDeep
    );
}

#[test]
fn folders_up_to_the_limits_import() {
    let mut names: Vec<String> = (0..MAX_FOLDERS - MAX_FOLDER_DEPTH)
        .map(|i| i.to_string())
        .collect();
    names.push(vec!["a"; MAX_FOLDER_DEPTH].join(" / "));
    let plan = parse_bitwarden(export_with_folders(&names).as_bytes()).unwrap();
    let mut vault = Vault::new();
    assert_eq!(plan.summary(&vault).new_folders, MAX_FOLDERS);
    plan.apply(&mut vault, 0).unwrap();
    assert_eq!(vault.folders().len(), MAX_FOLDERS);
    let reopened = Vault::from_bytes(&vault.to_bytes().unwrap()).unwrap();
    assert_eq!(reopened, vault);
}
