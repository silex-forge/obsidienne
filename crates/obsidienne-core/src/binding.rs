//! Liens et correspondance (conception D3, D5) : à qui le secret d'une
//! entrée peut être remis.
//!
//! La correspondance est **exacte** : un identifiant d'application octet
//! pour octet, une origine web octet pour octet dans sa seule écriture
//! canonique (format §2.2). Ni sous-domaine, ni domaine enregistrable, ni
//! changement de schéma ou de port. Une application ne reçoit jamais ce qui
//! est lié à une origine, ni un navigateur, pour une page, ce qui est lié à
//! une application — fût-ce lui-même.

use obsidienne_format::{FormatError, Link, Text, text};

/// Identité d'application donnée par le compositeur (grammaire de Géode).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppId(Text);

impl AppId {
    /// Identité vérifiée.
    ///
    /// # Errors
    /// [`FormatError::BadLink`] hors de la grammaire.
    pub fn new(id: &str) -> Result<Self, FormatError> {
        text::check_app_id(id.as_bytes())?;
        Ok(Self(Text::new(id)?))
    }

    /// L'identifiant.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// Origine web canonique : `schéma "://" hôte [":" port]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebOrigin(Text);

impl WebOrigin {
    /// Origine vérifiée ; toute autre écriture que la canonique est refusée.
    ///
    /// # Errors
    /// [`FormatError::BadOrigin`].
    pub fn new(origin: &str) -> Result<Self, FormatError> {
        text::check_origin(origin.as_bytes())?;
        Ok(Self(Text::new(origin)?))
    }

    /// L'origine.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// Celui pour qui le compositeur demande un secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Requester {
    /// Une application, pour elle-même.
    App(AppId),
    /// Un navigateur, pour la page de cette origine. L'origine est ce que
    /// le navigateur déclare : un navigateur compromis peut mentir (V7).
    Browser {
        /// Le navigateur.
        app: AppId,
        /// L'origine de la page.
        origin: WebOrigin,
    },
}

/// Vrai si l'un de ces liens désigne exactement ce demandeur.
#[must_use]
pub fn matches(links: &[Link], who: &Requester) -> bool {
    links.iter().any(|link| match (link, who) {
        (Link::App(id), Requester::App(app)) => *id == app.0,
        (Link::Web(linked), Requester::Browser { origin, .. }) => *linked == origin.0,
        _ => false,
    })
}

/// Vrai pour une identité `local.…` : une application installée hors dépôt,
/// dont l'empreinte change à chaque reconstruction et que rien n'atteste.
#[must_use]
pub fn is_local(link: &Link) -> bool {
    matches!(link, Link::App(id) if id.as_str().starts_with("local."))
}
