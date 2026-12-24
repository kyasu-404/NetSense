use ns_model::{Confidence, Layer, MsgKey, RuleId, Strength};

pub struct SignSpec {
    pub id: &'static str,
    pub strength: Strength,
    pub group: &'static str,
}

pub struct RuleSpec {
    pub id: RuleId,
    pub layer: Layer,
    pub max: Confidence,
    pub blocks: &'static [RuleId],
    pub title: MsgKey,
    pub advice: MsgKey,
}

const H01_BLOCKS: &[RuleId] = &[
    RuleId::H02,
    RuleId::H03,
    RuleId::H04,
    RuleId::H05,
    RuleId::H06,
    RuleId::H07,
    RuleId::H08,
    RuleId::H09,
    RuleId::H10,
    RuleId::H11,
    RuleId::H12,
    RuleId::H13,
    RuleId::H14,
    RuleId::H18,
    RuleId::H21,
];

const H02_BLOCKS: &[RuleId] = &[
    RuleId::H03,
    RuleId::H04,
    RuleId::H05,
    RuleId::H06,
    RuleId::H07,
    RuleId::H08,
    RuleId::H09,
    RuleId::H10,
    RuleId::H11,
    RuleId::H12,
    RuleId::H13,
    RuleId::H14,
    RuleId::H18,
    RuleId::H21,
];

const H03_BLOCKS: &[RuleId] = &[
    RuleId::H05,
    RuleId::H06,
    RuleId::H08,
    RuleId::H09,
    RuleId::H10,
    RuleId::H12,
    RuleId::H21,
];

const H04_BLOCKS: &[RuleId] = &[RuleId::H05, RuleId::H08];

const H05_BLOCKS: &[RuleId] = &[
    RuleId::H08,
    RuleId::H09,
    RuleId::H10,
    RuleId::H12,
    RuleId::H13,
    RuleId::H14,
    RuleId::H21,
];

const H06_BLOCKS: &[RuleId] = &[
    RuleId::H07,
    RuleId::H08,
    RuleId::H09,
    RuleId::H10,
    RuleId::H11,
    RuleId::H12,
    RuleId::H13,
    RuleId::H14,
    RuleId::H18,
    RuleId::H21,
];

const H07_BLOCKS: &[RuleId] = &[RuleId::H08];
const H08_BLOCKS: &[RuleId] = &[RuleId::H12, RuleId::H13, RuleId::H14];
const H09_BLOCKS: &[RuleId] = &[RuleId::H12, RuleId::H13, RuleId::H14];
const H11_BLOCKS: &[RuleId] = &[RuleId::H13, RuleId::H14];
const H22_BLOCKS: &[RuleId] = &[RuleId::H12, RuleId::H13];

/// Полный декларативный каталог правил H01–H23 (раздел 8.4 спецификации).
pub fn rules_catalog() -> &'static [RuleSpec] {
    &[
        RuleSpec {
            id: RuleId::H01,
            layer: Layer::Adapter,
            max: Confidence::High,
            blocks: H01_BLOCKS,
            title: MsgKey::H01Title,
            advice: MsgKey::H01Advice,
        },
        RuleSpec {
            id: RuleId::H02,
            layer: Layer::Adapter,
            max: Confidence::High,
            blocks: H02_BLOCKS,
            title: MsgKey::H02Title,
            advice: MsgKey::H02Advice,
        },
        RuleSpec {
            id: RuleId::H03,
            layer: Layer::Address,
            max: Confidence::High,
            blocks: H03_BLOCKS,
            title: MsgKey::H03Title,
            advice: MsgKey::H03Advice,
        },
        RuleSpec {
            id: RuleId::H04,
            layer: Layer::Address,
            max: Confidence::High,
            blocks: H04_BLOCKS,
            title: MsgKey::H04Title,
            advice: MsgKey::H04Advice,
        },
        RuleSpec {
            id: RuleId::H05,
            layer: Layer::Gateway,
            max: Confidence::High,
            blocks: H05_BLOCKS,
            title: MsgKey::H05Title,
            advice: MsgKey::H05Advice,
        },
        RuleSpec {
            id: RuleId::H06,
            layer: Layer::Route,
            max: Confidence::High,
            blocks: H06_BLOCKS,
            title: MsgKey::H06Title,
            advice: MsgKey::H06Advice,
        },
        RuleSpec {
            id: RuleId::H07,
            layer: Layer::Transport,
            max: Confidence::Medium,
            blocks: H07_BLOCKS,
            title: MsgKey::H07Title,
            advice: MsgKey::H07Advice,
        },
        RuleSpec {
            id: RuleId::H08,
            layer: Layer::Transport,
            max: Confidence::High,
            blocks: H08_BLOCKS,
            title: MsgKey::H08Title,
            advice: MsgKey::H08Advice,
        },
        RuleSpec {
            id: RuleId::H09,
            layer: Layer::Dns,
            max: Confidence::High,
            blocks: H09_BLOCKS,
            title: MsgKey::H09Title,
            advice: MsgKey::H09Advice,
        },
        RuleSpec {
            id: RuleId::H10,
            layer: Layer::Dns,
            max: Confidence::High,
            blocks: &[],
            title: MsgKey::H10Title,
            advice: MsgKey::H10Advice,
        },
        RuleSpec {
            id: RuleId::H11,
            layer: Layer::Service,
            max: Confidence::High,
            blocks: H11_BLOCKS,
            title: MsgKey::H11Title,
            advice: MsgKey::H11Advice,
        },
        RuleSpec {
            id: RuleId::H12,
            layer: Layer::Service,
            max: Confidence::High,
            blocks: &[],
            title: MsgKey::H12Title,
            advice: MsgKey::H12Advice,
        },
        RuleSpec {
            id: RuleId::H13,
            layer: Layer::Service,
            max: Confidence::High,
            blocks: &[],
            title: MsgKey::H13Title,
            advice: MsgKey::H13Advice,
        },
        RuleSpec {
            id: RuleId::H14,
            layer: Layer::Service,
            max: Confidence::High,
            blocks: &[],
            title: MsgKey::H14Title,
            advice: MsgKey::H14Advice,
        },
        RuleSpec {
            id: RuleId::H15,
            layer: Layer::Transport,
            max: Confidence::Medium,
            blocks: &[],
            title: MsgKey::H15Title,
            advice: MsgKey::H15Advice,
        },
        RuleSpec {
            id: RuleId::H16,
            layer: Layer::Adapter,
            max: Confidence::High,
            blocks: &[],
            title: MsgKey::H16Title,
            advice: MsgKey::H16Advice,
        },
        RuleSpec {
            id: RuleId::H17,
            layer: Layer::Transport,
            max: Confidence::High,
            blocks: &[],
            title: MsgKey::H17Title,
            advice: MsgKey::H17Advice,
        },
        RuleSpec {
            id: RuleId::H18,
            layer: Layer::Transport,
            max: Confidence::High,
            blocks: &[],
            title: MsgKey::H18Title,
            advice: MsgKey::H18Advice,
        },
        RuleSpec {
            id: RuleId::H19,
            layer: Layer::Info,
            max: Confidence::High,
            blocks: &[],
            title: MsgKey::H19Title,
            advice: MsgKey::H19Advice,
        },
        RuleSpec {
            id: RuleId::H20,
            layer: Layer::Adapter,
            max: Confidence::High,
            blocks: &[],
            title: MsgKey::H20Title,
            advice: MsgKey::H20Advice,
        },
        RuleSpec {
            id: RuleId::H21,
            layer: Layer::Service,
            max: Confidence::High,
            blocks: &[],
            title: MsgKey::H21Title,
            advice: MsgKey::H21Advice,
        },
        RuleSpec {
            id: RuleId::H22,
            layer: Layer::Dns,
            max: Confidence::High,
            blocks: H22_BLOCKS,
            title: MsgKey::H22Title,
            advice: MsgKey::H22Advice,
        },
        RuleSpec {
            id: RuleId::H23,
            layer: Layer::Service,
            max: Confidence::High,
            blocks: &[],
            title: MsgKey::H23Title,
            advice: MsgKey::H23Advice,
        },
    ]
}
