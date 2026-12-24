use serde::{Deserialize, Serialize};

/// Трёхзначная логика Клини.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Tri {
    True,
    False,
    #[default]
    Unknown,
}

impl std::ops::Not for Tri {
    type Output = Self;
    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }
}

impl Tri {
    pub fn from_bool(v: bool) -> Self {
        if v { Self::True } else { Self::False }
    }

    pub fn from_option(v: Option<bool>) -> Self {
        match v {
            Some(true) => Self::True,
            Some(false) => Self::False,
            None => Self::Unknown,
        }
    }

    pub fn is_true(self) -> bool {
        self == Self::True
    }

    pub fn is_false(self) -> bool {
        self == Self::False
    }

    pub fn is_unknown(self) -> bool {
        self == Self::Unknown
    }

    pub fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    pub fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }

    pub fn xor(self, other: Self) -> Self {
        match (self, other) {
            (Self::True, Self::False) | (Self::False, Self::True) => Self::True,
            (Self::True, Self::True) | (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }

    pub fn all(iter: impl IntoIterator<Item = Self>) -> Self {
        let mut acc = Self::True;
        for v in iter {
            acc = acc.and(v);
            if acc == Self::False {
                return Self::False;
            }
        }
        acc
    }

    pub fn any(iter: impl IntoIterator<Item = Self>) -> Self {
        let mut acc = Self::False;
        for v in iter {
            acc = acc.or(v);
            if acc == Self::True {
                return Self::True;
            }
        }
        acc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kleene_not_table() {
        assert_eq!(!Tri::True, Tri::False);
        assert_eq!(!Tri::False, Tri::True);
        assert_eq!(!Tri::Unknown, Tri::Unknown);
    }

    #[test]
    fn kleene_and_table() {
        assert_eq!(Tri::True.and(Tri::True), Tri::True);
        assert_eq!(Tri::True.and(Tri::False), Tri::False);
        assert_eq!(Tri::True.and(Tri::Unknown), Tri::Unknown);
        assert_eq!(Tri::False.and(Tri::True), Tri::False);
        assert_eq!(Tri::False.and(Tri::False), Tri::False);
        assert_eq!(Tri::False.and(Tri::Unknown), Tri::False);
        assert_eq!(Tri::Unknown.and(Tri::True), Tri::Unknown);
        assert_eq!(Tri::Unknown.and(Tri::False), Tri::False);
        assert_eq!(Tri::Unknown.and(Tri::Unknown), Tri::Unknown);
    }

    #[test]
    fn kleene_or_table() {
        assert_eq!(Tri::True.or(Tri::True), Tri::True);
        assert_eq!(Tri::True.or(Tri::False), Tri::True);
        assert_eq!(Tri::True.or(Tri::Unknown), Tri::True);
        assert_eq!(Tri::False.or(Tri::True), Tri::True);
        assert_eq!(Tri::False.or(Tri::False), Tri::False);
        assert_eq!(Tri::False.or(Tri::Unknown), Tri::Unknown);
        assert_eq!(Tri::Unknown.or(Tri::True), Tri::True);
        assert_eq!(Tri::Unknown.or(Tri::False), Tri::Unknown);
        assert_eq!(Tri::Unknown.or(Tri::Unknown), Tri::Unknown);
    }

    #[test]
    fn kleene_xor_table() {
        assert_eq!(Tri::True.xor(Tri::False), Tri::True);
        assert_eq!(Tri::False.xor(Tri::True), Tri::True);
        assert_eq!(Tri::True.xor(Tri::True), Tri::False);
        assert_eq!(Tri::False.xor(Tri::False), Tri::False);
        assert_eq!(Tri::True.xor(Tri::Unknown), Tri::Unknown);
        assert_eq!(Tri::Unknown.xor(Tri::False), Tri::Unknown);
        assert_eq!(Tri::Unknown.xor(Tri::Unknown), Tri::Unknown);
    }
}
