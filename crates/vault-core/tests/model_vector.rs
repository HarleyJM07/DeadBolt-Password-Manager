//! Checked-in vault with one of everything: guards the payload schema
//! (model version 1) against accidental changes. If this fails after an
//! intentional schema change, bump `MODEL_VERSION` and add a migration;
//! never regenerate the vector to make the test pass.

use std::path::{Path, PathBuf};

use vault_core::UnlockedVault;
use vault_core::crypto::KdfParams;
use vault_core::model::{
    Address, Card, CustomField, EntryContent, EntryKind, EntryType, Identity, Login,
};

const PASSWORD: &str = "correct horse battery staple";
const T0: u64 = 1_765_000_000;

fn vector_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/v1_model.vault")
}

#[test]
fn reads_v1_model_vector() {
    let opened = UnlockedVault::open(vector_path(), PASSWORD, 0).unwrap();
    let vault = opened.vault();

    let work = vault.folders().iter().find(|f| f.name() == "Work").unwrap();
    let dev = vault.folders().iter().find(|f| f.name() == "Dev").unwrap();
    assert_eq!(dev.parent_id(), Some(work.id()));

    let summaries = vault.summaries();
    let titles: Vec<_> = summaries.iter().map(|s| s.title.as_str()).collect();
    assert_eq!(titles, ["GitHub", "Me", "Visa"]);

    let github = vault.entry(summaries[0].id).unwrap();
    assert_eq!(github.folder_id(), Some(dev.id()));
    assert_eq!(github.tags(), ["code", "2fa"]);
    assert_eq!((github.created_at(), github.updated_at()), (T0, T0 + 60));
    let content = github.content();
    assert!(content.favorite);
    assert_eq!(content.notes.expose(), "recovery codes in safe");
    assert_eq!(content.custom_fields[0].name, "API token");
    assert_eq!(content.custom_fields[0].value.expose(), "ghp_example");
    assert!(content.custom_fields[0].is_secret);
    let EntryKind::Login(login) = &content.kind else {
        panic!("not a login")
    };
    assert_eq!(login.username, "octocat");
    assert_eq!(login.password.expose(), "hunter2!");
    assert_eq!(
        login.urls,
        ["https://github.com/login", "https://gist.github.com"]
    );

    let me = vault.entry(summaries[1].id).unwrap();
    let EntryKind::Identity(id) = &me.content().kind else {
        panic!("not an identity")
    };
    assert_eq!(
        (id.first_name.as_str(), id.last_name.as_str()),
        ("Ada", "Lovelace")
    );
    assert_eq!(id.address.city, "London");
    assert_eq!(id.passport_number.expose(), "P1234567");

    let visa = vault.entry(summaries[2].id).unwrap();
    assert_eq!(summaries[2].entry_type, EntryType::Card);
    assert_eq!(summaries[2].subtitle, "Visa •••• 1111");
    let EntryKind::Card(card) = &visa.content().kind else {
        panic!("not a card")
    };
    assert_eq!(card.number.expose(), "4111 1111 1111 1111");
    assert_eq!((card.exp_month, card.exp_year), (Some(12), Some(2030)));
    assert_eq!(card.cvv.expose(), "123");

    let trashed: Vec<_> = vault.trash().collect();
    assert_eq!(trashed.len(), 1);
    assert_eq!(trashed[0].content().title, "Old login");
    assert_eq!(trashed[0].deleted_at(), Some(T0 + 120));
}

/// Writes the vector. Run once, deliberately:
/// `cargo test -p vault-core --test model_vector -- --ignored`
#[test]
#[ignore = "regenerates a checked-in file"]
fn generate_v1_model_vector() {
    let path = vector_path();
    let _ = std::fs::remove_file(&path);
    let kdf = KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap();
    let mut opened = UnlockedVault::create(&path, PASSWORD, kdf, 0).unwrap();
    let vault = opened.vault_mut();

    let work = vault.create_folder("Work", None).unwrap();
    let dev = vault.create_folder("Dev", Some(work)).unwrap();

    let mut github = EntryContent::new(
        "GitHub",
        EntryKind::Login(Login {
            username: "octocat".into(),
            password: "hunter2!".into(),
            urls: vec![
                "https://github.com/login".into(),
                "https://gist.github.com".into(),
            ],
        }),
    );
    github.favorite = true;
    github.notes = "recovery codes in safe".into();
    github.custom_fields.push(CustomField {
        name: "API token".into(),
        value: "ghp_example".into(),
        is_secret: true,
    });
    let gh = vault
        .add_entry(github, Some(dev), vec!["code".into(), "2fa".into()], T0)
        .unwrap();
    let mut github = vault.entry(gh).unwrap().content().clone();
    github.title = "GitHub".into();
    vault.update_entry(gh, github, T0 + 60).unwrap();

    let card = Card {
        cardholder_name: "Ada Lovelace".into(),
        brand: "Visa".into(),
        number: "4111 1111 1111 1111".into(),
        exp_month: Some(12),
        exp_year: Some(2030),
        cvv: "123".into(),
        pin: "0000".into(),
    };
    vault
        .add_entry(
            EntryContent::new("Visa", EntryKind::Card(card)),
            Some(work),
            vec![],
            T0,
        )
        .unwrap();

    let identity = Identity {
        first_name: "Ada".into(),
        last_name: "Lovelace".into(),
        email: "ada@example.com".into(),
        address: Address {
            city: "London".into(),
            country: "GB".into(),
            ..Address::default()
        },
        passport_number: "P1234567".into(),
        ..Identity::default()
    };
    vault
        .add_entry(
            EntryContent::new("Me", EntryKind::Identity(Box::new(identity))),
            None,
            vec![],
            T0,
        )
        .unwrap();

    let old = vault
        .add_entry(
            EntryContent::new("Old login", EntryKind::Login(Login::default())),
            None,
            vec![],
            T0,
        )
        .unwrap();
    vault.trash_entry(old, T0 + 120).unwrap();

    opened.save().unwrap();
}
