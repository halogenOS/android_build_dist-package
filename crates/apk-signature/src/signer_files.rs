// SPDX-License-Identifier: GPL-3.0-or-later

const DIRECTORY: &str = "META-INF/";

const MANIFEST: &str = "META-INF/MANIFEST.MF";

const EXTENSIONS: [&str; 4] = [".SF", ".RSA", ".DSA", ".EC"];

const PREFIX: &str = "SIG-";

pub(crate) fn is_written_by_signer(name: &str) -> bool {
    let capitals = name.to_ascii_uppercase();
    if capitals == MANIFEST {
        return true;
    }
    let Some(file) = capitals.strip_prefix(DIRECTORY) else {
        return false;
    };
    let has_signature_extension = EXTENSIONS.iter().any(|extension| file.ends_with(extension));
    !file.contains('/') && (file.starts_with(PREFIX) || has_signature_extension)
}
