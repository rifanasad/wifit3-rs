use super::*;

struct FakeFs {
    dirs: Vec<String>,
    files: Vec<String>,
}

impl FakeFs {
    fn new() -> Self {
        Self {
            dirs: vec!["/root".to_string()],
            files: vec!["/root/a.txt".to_string(), "/root/b.txt".to_string()],
        }
    }
}

impl PathFs for FakeFs {
    fn is_dir(&self, path: &str) -> bool {
        self.dirs.iter().any(|dir| dir == path)
    }
    fn is_file(&self, path: &str) -> bool {
        self.files.iter().any(|file| file == path)
    }
    fn list_dir(&self, _path: &str) -> Vec<String> {
        Vec::new()
    }
    fn glob_files(&self, pattern: &str) -> Vec<String> {
        if pattern.ends_with("*.txt") { self.files.clone() } else { Vec::new() }
    }
    fn cwd(&self) -> String {
        "/root".to_string()
    }
    fn home(&self) -> String {
        "/home/tester".to_string()
    }
    fn user(&self) -> String {
        "tester".to_string()
    }
}

#[test]
fn path_helpers_split_name_and_parent() {
    assert_eq!(base_name("/root/a.txt"), "a.txt");
    assert_eq!(base_name("/root/"), "root");
    assert_eq!(parent_dir("/root/a.txt"), "/root");
}

#[test]
fn expand_user_handles_home() {
    let fs = FakeFs::new();
    assert_eq!(expand_user("~", &fs), "/home/tester");
    assert_eq!(expand_user("~/x", &fs), "/home/tester/x");
    assert_eq!(expand_user("/root", &fs), "/root");
}

#[test]
fn path_picker_open_uses_existing_dir_as_root() {
    let fs = FakeFs::new();
    let mut modal = PathPickerModal::open(&fs, "/root", PickerOptions::default());
    assert_eq!(modal.root(), "/root");
    assert_eq!(modal.path_input(), "/root");
    modal.submit_path("/root/a.txt", &fs);
    assert_eq!(modal.dismissed(), Some(&["/root/a.txt".to_string()][..]));
}

#[test]
fn path_picker_accept_directory_reroot() {
    let fs = FakeFs::new();
    let mut modal = PathPickerModal::open(&fs, "/root", PickerOptions::default());
    modal.accept("/root", &fs);
    assert_eq!(modal.root(), "/root");
    modal.cancel();
    assert!(modal.cancelled());
}

#[test]
fn path_picker_glob_and_checked_paths() {
    let fs = FakeFs::new();
    let mut modal = PathPickerModal::open(&fs, "/root", PickerOptions::default());
    modal.check_glob_matches("root/*.txt", &fs);
    let checked = modal.checked().to_vec();
    assert_eq!(checked.len(), 2);
    assert!(modal.notices().iter().any(|notice| notice.contains("Added 2 files")));
}

#[test]
fn path_input_browse_and_picked() {
    let fs = FakeFs::new();
    let mut input = PathInput::new("/root", false, "Pick", "", false);
    let modal = input.browse(&fs);
    assert_eq!(modal.root(), "/root");
    input.picked(Some(&["/root/a.txt".to_string()]));
    assert_eq!(input.value(), "/root/a.txt");
}
