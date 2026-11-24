// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::rc::Rc;

use byte_io::{Body, SourceBody};
use release::{Content, ImagePath, SourceChange};

use crate::app_import::installed_apk;
use crate::delta::edited_file;
use crate::dex_import::installed_jar;
use crate::signed::signed_apk;
use crate::stock::fixed_stock_file;
use crate::{FileToFill, ImageBuildError};

pub(crate) fn unfree_content(file: &FileToFill<'_>) -> Result<Rc<dyn Body>, ImageBuildError> {
    let ours = match &file.edit {
        None => Rc::new(SourceBody::new(Rc::clone(&file.fetched))),
        Some(edit) => {
            edited_file(Rc::clone(&file.fetched), edit).map_err(|source| ImageBuildError::Edit {
                path: file.path.clone(),
                source,
            })?
        }
    };
    match file.content {
        Content::Fetched { .. } => Ok(ours),
        Content::Changed { change, .. } => changed_file(ours, change, file.path),
        Content::Stock { fixups, change, .. } => {
            let fixed =
                fixed_stock_file(ours, fixups).map_err(|source| ImageBuildError::StockFixup {
                    path: file.path.clone(),
                    source,
                })?;
            match change {
                None => Ok(fixed),
                Some(change) => changed_file(fixed, change, file.path),
            }
        }
    }
}

fn changed_file(
    file: Rc<dyn Body>,
    change: &SourceChange,
    path: &ImagePath,
) -> Result<Rc<dyn Body>, ImageBuildError> {
    match change {
        SourceChange::SignatureCut {
            offset, signature, ..
        } => signed_apk(file, *offset, signature).map_err(|source| ImageBuildError::SignatureCut {
            path: path.clone(),
            source,
        }),
        SourceChange::DexImport { .. } => {
            installed_jar(&*file).map_err(|source| ImageBuildError::DexImport {
                path: path.clone(),
                source,
            })
        }
        SourceChange::AppImport { signature, .. } => {
            installed_apk(&*file, signature).map_err(|source| ImageBuildError::AppImport {
                path: path.clone(),
                source,
            })
        }
    }
}
