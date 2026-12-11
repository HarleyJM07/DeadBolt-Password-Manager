use super::*;
use crate::secret::SecretString;

const T0: u64 = 1_765_000_000;
const DAY: u64 = 24 * 60 * 60;

fn login(title: &str, username: &str, password: &str, url: &str) -> EntryContent {
    EntryContent::new(
        title,
        EntryKind::Login(Login {
            username: username.into(),
            password: password.into(),
            urls: vec![url.into()],
        }),
    )
}

fn card(title: &str, number: &str) -> EntryContent {
    EntryContent::new(
        title,
        EntryKind::Card(Card {
            brand: "Visa".into(),
            number: number.into(),
            exp_month: Some(4),
            exp_year: Some(2029),
            cvv: "123".into(),
            ..Card::default()
        }),
    )
}

fn tags(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn titles(summaries: &[EntrySummary]) -> Vec<&str> {
    summaries.iter().map(|s| s.title.as_str()).collect()
}

#[test]
fn bytes_round_trip() {
    let mut vault = Vault::new();
    let work = vault.create_folder("Work", None).unwrap();
    vault
        .add_entry(
            login("GitHub", "me", "pw", "https://github.com"),
            Some(work),
            tags(&["dev"]),
            T0,
        )
        .unwrap();
    vault
        .add_entry(card("Visa", "4111111111111111"), None, vec![], T0)
        .unwrap();
    let mut identity = Identity {
        first_name: "Ada".into(),
        ..Identity::default()
    };
    identity.passport_number = "X123".into();
    let mut content = EntryContent::new("Me", EntryKind::Identity(Box::new(identity)));
    content.custom_fields.push(CustomField {
        name: "pin".into(),
        value: "0000".into(),
        is_secret: true,
    });
    content.notes = SecretString::from("note");
    vault.add_entry(content, None, vec![], T0).unwrap();

    let decoded = Vault::from_bytes(&vault.to_bytes().unwrap()).unwrap();
    assert_eq!(decoded, vault);
}

#[test]
fn from_bytes_rejects_garbage_and_unknown_versions() {
    assert!(matches!(
        Vault::from_bytes(b"\xff\x00"),
        Err(ModelError::Malformed(_))
    ));

    let mut future = Vault::new();
    future.version = MODEL_VERSION + 1;
    let mut bytes = Vec::new();
    ciborium::into_writer(&future, &mut bytes).unwrap();
    assert_eq!(
        Vault::from_bytes(&bytes).unwrap_err(),
        ModelError::UnsupportedVersion(MODEL_VERSION + 1)
    );
}

#[test]
fn from_bytes_rejects_broken_invariants() {
    let encode = |v: &Vault| {
        let mut out = Vec::new();
        ciborium::into_writer(v, &mut out).unwrap();
        out
    };

    let mut vault = Vault::new();
    let a = vault.create_folder("A", None).unwrap();
    let b = vault.create_folder("B", Some(a)).unwrap();
    vault.folders[0].parent_id = Some(b); // A -> B -> A
    assert_eq!(
        Vault::from_bytes(&encode(&vault)).unwrap_err(),
        ModelError::FolderCycle
    );

    let mut vault = Vault::new();
    let id = vault
        .add_entry(login("x", "", "", ""), None, vec![], T0)
        .unwrap();
    vault.entries[0].folder_id = Some(Uuid::new_v4());
    assert_eq!(
        Vault::from_bytes(&encode(&vault)).unwrap_err(),
        ModelError::UnknownFolder
    );

    vault.entries[0].folder_id = None;
    let dup = vault.entry(id).unwrap().clone();
    vault.entries.push(dup);
    assert!(matches!(
        Vault::from_bytes(&encode(&vault)),
        Err(ModelError::Malformed(_))
    ));
}

#[test]
fn add_update_and_timestamps() {
    let mut vault = Vault::new();
    let id = vault
        .add_entry(login("Old", "u", "p", "x.com"), None, vec![], T0)
        .unwrap();
    vault
        .update_entry(id, login("New", "u", "p2", "x.com"), T0 + 5)
        .unwrap();
    let entry = vault.entry(id).unwrap();
    assert_eq!(entry.content().title, "New");
    assert_eq!((entry.created_at(), entry.updated_at()), (T0, T0 + 5));
    assert_eq!(
        vault.update_entry(Uuid::new_v4(), login("", "", "", ""), T0),
        Err(ModelError::UnknownEntry)
    );
}

#[test]
fn rejects_invalid_card_month() {
    let mut vault = Vault::new();
    let mut content = card("Bad", "4111111111111111");
    if let EntryKind::Card(c) = &mut content.kind {
        c.exp_month = Some(13);
    }
    assert!(matches!(
        vault.add_entry(content, None, vec![], T0),
        Err(ModelError::InvalidField(_))
    ));
}

#[test]
fn tags_are_normalized() {
    let mut vault = Vault::new();
    let id = vault
        .add_entry(
            login("a", "", "", ""),
            None,
            tags(&[" Work ", "work", "", "Personal"]),
            T0,
        )
        .unwrap();
    assert_eq!(vault.entry(id).unwrap().tags(), ["Work", "Personal"]);
    vault
        .add_entry(login("b", "", "", ""), None, tags(&["WORK", "bills"]), T0)
        .unwrap();
    assert_eq!(vault.all_tags(), ["bills", "Personal", "Work"]);
}

#[test]
fn trash_restore_and_purge() {
    let mut vault = Vault::new();
    let a = vault
        .add_entry(login("A", "", "", ""), None, vec![], T0)
        .unwrap();
    let b = vault
        .add_entry(login("B", "", "", ""), None, vec![], T0)
        .unwrap();

    vault.trash_entry(a, T0 + DAY).unwrap();
    vault.trash_entry(a, T0 + 2 * DAY).unwrap(); // keeps the first deletion time
    assert_eq!(vault.entry(a).unwrap().deleted_at(), Some(T0 + DAY));
    assert_eq!(titles(&vault.summaries()), ["B"]);
    assert_eq!(titles(&vault.trash_summaries()), ["A"]);

    vault.restore_entry(a, T0 + 3 * DAY).unwrap();
    assert_eq!(vault.summaries().len(), 2);

    vault.trash_entry(a, T0).unwrap();
    vault.trash_entry(b, T0 + 10 * DAY).unwrap();
    assert_eq!(vault.purge_expired_trash(T0 + 30 * DAY - 1), 0);
    assert_eq!(vault.purge_expired_trash(T0 + 30 * DAY), 1);
    assert!(vault.entry(a).is_none());
    assert_eq!(vault.empty_trash(), 1);
    assert_eq!(vault.entries().count() + vault.trash().count(), 0);
}

#[test]
fn delete_permanently() {
    let mut vault = Vault::new();
    let a = vault
        .add_entry(login("A", "", "", ""), None, vec![], T0)
        .unwrap();
    vault.delete_entry_permanently(a).unwrap();
    assert_eq!(
        vault.delete_entry_permanently(a),
        Err(ModelError::UnknownEntry)
    );
}

#[test]
fn folder_tree_operations() {
    let mut vault = Vault::new();
    let root = vault.create_folder("Root", None).unwrap();
    let child = vault.create_folder("  Child ", Some(root)).unwrap();
    let grandchild = vault.create_folder("Grandchild", Some(child)).unwrap();
    assert_eq!(vault.folder(child).unwrap().name(), "Child");

    assert_eq!(
        vault.create_folder("  ", None),
        Err(ModelError::EmptyFolderName)
    );
    assert_eq!(
        vault.create_folder("x", Some(Uuid::new_v4())),
        Err(ModelError::UnknownFolder)
    );
    assert_eq!(
        vault.move_folder(root, Some(grandchild)),
        Err(ModelError::FolderCycle)
    );
    assert_eq!(
        vault.move_folder(root, Some(root)),
        Err(ModelError::FolderCycle)
    );

    vault.move_folder(grandchild, None).unwrap();
    assert_eq!(vault.folder(grandchild).unwrap().parent_id(), None);
    vault.rename_folder(root, "Renamed").unwrap();
    assert_eq!(vault.folder(root).unwrap().name(), "Renamed");
}

#[test]
fn deleting_a_folder_moves_contents_to_its_parent() {
    let mut vault = Vault::new();
    let root = vault.create_folder("Root", None).unwrap();
    let mid = vault.create_folder("Mid", Some(root)).unwrap();
    let leaf = vault.create_folder("Leaf", Some(mid)).unwrap();
    let live = vault
        .add_entry(login("e", "", "", ""), Some(mid), vec![], T0)
        .unwrap();
    let trashed = vault
        .add_entry(login("t", "", "", ""), Some(mid), vec![], T0)
        .unwrap();
    vault.trash_entry(trashed, T0).unwrap();

    vault.delete_folder(mid, T0 + 1).unwrap();
    assert!(vault.folder(mid).is_none());
    assert_eq!(vault.folder(leaf).unwrap().parent_id(), Some(root));
    assert_eq!(vault.entry(live).unwrap().folder_id(), Some(root));
    assert_eq!(vault.entry(trashed).unwrap().folder_id(), Some(root));
    // Still a valid vault after the change.
    Vault::from_bytes(&vault.to_bytes().unwrap()).unwrap();
}

#[test]
fn search_matches_metadata_but_never_secrets() {
    let mut vault = Vault::new();
    let banking = vault.create_folder("Banking", None).unwrap();
    vault
        .add_entry(
            login(
                "GitHub",
                "octocat",
                "s3cret-password",
                "https://github.com/login",
            ),
            None,
            tags(&["dev"]),
            T0,
        )
        .unwrap();
    vault
        .add_entry(
            card("My Visa", "4111 1111 1111 9876"),
            Some(banking),
            vec![],
            T0,
        )
        .unwrap();
    let mut with_notes = login("Notes", "", "", "");
    with_notes.notes = "github recovery codes".into();
    vault.add_entry(with_notes, None, vec![], T0).unwrap();

    assert_eq!(titles(&vault.search("GITHUB")), ["GitHub"]); // title + host, not notes
    assert_eq!(titles(&vault.search("octocat")), ["GitHub"]);
    assert_eq!(titles(&vault.search("dev git")), ["GitHub"]);
    assert_eq!(titles(&vault.search("banking")), ["My Visa"]);
    assert_eq!(titles(&vault.search("9876")), ["My Visa"]); // last 4 is shown anyway
    assert!(vault.search("s3cret").is_empty());
    assert!(vault.search("recovery").is_empty());
    assert!(vault.search("4111").is_empty());
    assert!(vault.search("123").is_empty()); // CVV
    assert_eq!(vault.search("").len(), 3);
}

#[test]
fn summaries_contain_no_secrets() {
    let mut vault = Vault::new();
    let mut content = login("Site", "user", "TOPSECRET", "https://site.example");
    content.notes = "TOPSECRET".into();
    content.custom_fields.push(CustomField {
        name: "api".into(),
        value: "TOPSECRET".into(),
        is_secret: true,
    });
    vault.add_entry(content, None, vec![], T0).unwrap();
    vault
        .add_entry(card("Card", "4111 1111 1111 1234"), None, vec![], T0)
        .unwrap();

    let json = format!("{:?}", vault.summaries());
    assert!(!json.contains("TOPSECRET"));
    assert!(!json.contains("4111"));

    let card = vault.search("card").pop().unwrap();
    assert_eq!(card.subtitle, "Visa •••• 1234");
    let site = vault.search("site").pop().unwrap();
    assert_eq!(site.url_host.as_deref(), Some("site.example"));
    assert_eq!(site.subtitle, "user");
}
