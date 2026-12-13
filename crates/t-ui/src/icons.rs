#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PhosphorIcon {
    // Titlebar & mini-strip controls
    GearSixDuotone,
    GearSixFill,
    InfoDuotone,
    PictureInPictureDuotone,
    ArrowsOutSimpleFill,
    MinusRegular,
    XRegular,
    CaretDownRegular,
    CaretLeftRegular,

    // Navigation & feedback
    ArrowLeftDuotone,
    ArrowDownFill,
    ArrowUpFill,
    CheckCircleFill,
    WarningCircleFill,
    XCircleFill,

    // Nodes & search
    LightningFill,
    SortAscendingDuotone,
    SortAscendingFill,
    MagnifyingGlassDuotone,

    // Import & profiles
    CloudArrowDownDuotone,
    CloudArrowDownFill,
    LinkSimpleDuotone,
    FileCodeDuotone,
    FolderOpenDuotone,
    ArrowsClockwiseDuotone,
    TrashDuotone,

    // Settings & theme & footer
    ShieldCheckDuotone,
    ShieldCheckFill,
    GlobeSimpleDuotone,
    GlobeSimpleFill,
    GlobeHemisphereEastFill,
    SunDuotone,
    SunFill,
    MoonStarsDuotone,
    MoonStarsFill,
    SlidersHorizontalDuotone,
    SlidersHorizontalFill,
    PlugsConnectedDuotone,
    PlugsConnectedFill,
    FoldersDuotone,
    FoldersFill,
}

impl PhosphorIcon {
    pub fn image_source(self) -> nsh_core::element::ImageSrc {
        use nsh_core::element::ImageSrc;
        use std::{cell::RefCell, collections::HashMap};
        thread_local! {
            static ICONS: RefCell<HashMap<PhosphorIcon, ImageSrc>> = RefCell::default();
        }
        ICONS.with_borrow_mut(|icons| {
            icons
                .entry(self)
                .or_insert_with(|| ImageSrc::svg_markup(self.source()))
                .clone()
        })
    }

    pub fn source(self) -> &'static str {
        match self {
            Self::GearSixDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/gear-six-duotone.svg")
            }
            Self::GearSixFill => {
                include_str!("../../../assets/icons/phosphor/fill/gear-six-fill.svg")
            }
            Self::InfoDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/info-duotone.svg")
            }
            Self::PictureInPictureDuotone => {
                include_str!(
                    "../../../assets/icons/phosphor/duotone/picture-in-picture-duotone.svg"
                )
            }
            Self::ArrowsOutSimpleFill => {
                include_str!("../../../assets/icons/phosphor/fill/arrows-out-simple-fill.svg")
            }
            Self::MinusRegular => {
                include_str!("../../../assets/icons/phosphor/regular/minus.svg")
            }
            Self::XRegular => {
                include_str!("../../../assets/icons/phosphor/regular/x.svg")
            }
            Self::CaretDownRegular => {
                include_str!("../../../assets/icons/phosphor/regular/caret-down.svg")
            }
            Self::CaretLeftRegular => {
                include_str!("../../../assets/icons/phosphor/regular/caret-left.svg")
            }
            Self::ArrowLeftDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/arrow-left-duotone.svg")
            }
            Self::ArrowDownFill => {
                include_str!("../../../assets/icons/phosphor/fill/arrow-down-fill.svg")
            }
            Self::ArrowUpFill => {
                include_str!("../../../assets/icons/phosphor/fill/arrow-up-fill.svg")
            }
            Self::CheckCircleFill => {
                include_str!("../../../assets/icons/phosphor/fill/check-circle-fill.svg")
            }
            Self::WarningCircleFill => {
                include_str!("../../../assets/icons/phosphor/fill/warning-circle-fill.svg")
            }
            Self::XCircleFill => {
                include_str!("../../../assets/icons/phosphor/fill/x-circle-fill.svg")
            }
            Self::LightningFill => {
                include_str!("../../../assets/icons/phosphor/fill/lightning-fill.svg")
            }
            Self::SortAscendingDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/sort-ascending-duotone.svg")
            }
            Self::SortAscendingFill => {
                include_str!("../../../assets/icons/phosphor/fill/sort-ascending-fill.svg")
            }
            Self::MagnifyingGlassDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/magnifying-glass-duotone.svg")
            }
            Self::CloudArrowDownDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/cloud-arrow-down-duotone.svg")
            }
            Self::CloudArrowDownFill => {
                include_str!("../../../assets/icons/phosphor/fill/cloud-arrow-down-fill.svg")
            }
            Self::LinkSimpleDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/link-simple-duotone.svg")
            }
            Self::FileCodeDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/file-code-duotone.svg")
            }
            Self::FolderOpenDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/folder-open-duotone.svg")
            }
            Self::ArrowsClockwiseDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/arrows-clockwise-duotone.svg")
            }
            Self::TrashDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/trash-duotone.svg")
            }
            Self::ShieldCheckDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/shield-check-duotone.svg")
            }
            Self::ShieldCheckFill => {
                include_str!("../../../assets/icons/phosphor/fill/shield-check-fill.svg")
            }
            Self::GlobeSimpleDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/globe-simple-duotone.svg")
            }
            Self::GlobeSimpleFill => {
                include_str!("../../../assets/icons/phosphor/fill/globe-simple-fill.svg")
            }
            Self::GlobeHemisphereEastFill => {
                include_str!("../../../assets/icons/phosphor/fill/globe-hemisphere-east-fill.svg")
            }
            Self::SunDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/sun-duotone.svg")
            }
            Self::SunFill => include_str!("../../../assets/icons/phosphor/fill/sun-fill.svg"),
            Self::MoonStarsDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/moon-stars-duotone.svg")
            }
            Self::MoonStarsFill => {
                include_str!("../../../assets/icons/phosphor/fill/moon-stars-fill.svg")
            }
            Self::SlidersHorizontalDuotone => {
                include_str!(
                    "../../../assets/icons/phosphor/duotone/sliders-horizontal-duotone.svg"
                )
            }
            Self::SlidersHorizontalFill => {
                include_str!("../../../assets/icons/phosphor/fill/sliders-horizontal-fill.svg")
            }
            Self::PlugsConnectedDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/plugs-connected-duotone.svg")
            }
            Self::PlugsConnectedFill => {
                include_str!("../../../assets/icons/phosphor/fill/plugs-connected-fill.svg")
            }
            Self::FoldersDuotone => {
                include_str!("../../../assets/icons/phosphor/duotone/folders-duotone.svg")
            }
            Self::FoldersFill => {
                include_str!("../../../assets/icons/phosphor/fill/folders-fill.svg")
            }
        }
    }
}
