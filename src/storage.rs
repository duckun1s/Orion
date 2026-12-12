use std::{fs::File, path::Path};

pub fn restrict_file_permissions(file: &File, mode: u32, description: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = file.set_permissions(std::fs::Permissions::from_mode(mode)) {
            eprintln!("Warning: unable to restrict {description} permissions: {error}");
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (file, mode, description);
    }
}

pub fn restrict_path_permissions(path: &Path, mode: u32, description: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)) {
            eprintln!("Warning: unable to restrict {description} permissions: {error}");
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode, description);
    }
}
