// Approved isolated glyphs from the WinDiag 1.28 visual handoff.
fn glyph(id: &str) -> Option<Glyph> {
    let value = match id {
        "c8.aida64.pencil" => Glyph {
            inset: [299, 17],
            size: [19, 19],
            rgba: include_bytes!("../assets/repair-1.28/c8.aida64.pencil.rgba"),
        },
        "c8.lhm.pencil" => Glyph {
            inset: [299, 17],
            size: [19, 19],
            rgba: include_bytes!("../assets/repair-1.28/c8.lhm.pencil.rgba"),
        },
        "c8.macrorit.pencil" => Glyph {
            inset: [299, 18],
            size: [20, 19],
            rgba: include_bytes!("../assets/repair-1.28/c8.macrorit.pencil.rgba"),
        },
        "c8.crystaldiskinfo.pencil" => Glyph {
            inset: [300, 17],
            size: [19, 20],
            rgba: include_bytes!("../assets/repair-1.28/c8.crystaldiskinfo.pencil.rgba"),
        },
        "c8.victoria.pencil" => Glyph {
            inset: [299, 18],
            size: [20, 19],
            rgba: include_bytes!("../assets/repair-1.28/c8.victoria.pencil.rgba"),
        },
        "c8.auslogics_defrag.pencil" => Glyph {
            inset: [300, 18],
            size: [19, 19],
            rgba: include_bytes!("../assets/repair-1.28/c8.auslogics_defrag.pencil.rgba"),
        },
        "c8.auslogics_ssd.pencil" => Glyph {
            inset: [300, 18],
            size: [20, 19],
            rgba: include_bytes!("../assets/repair-1.28/c8.auslogics_ssd.pencil.rgba"),
        },
        "c8.bleachbit.pencil" => Glyph {
            inset: [300, 18],
            size: [20, 19],
            rgba: include_bytes!("../assets/repair-1.28/c8.bleachbit.pencil.rgba"),
        },
        "c8.cleanmgrplus.pencil" => Glyph {
            inset: [300, 18],
            size: [20, 19],
            rgba: include_bytes!("../assets/repair-1.28/c8.cleanmgrplus.pencil.rgba"),
        },
        "c8.reg_organizer.pencil" => Glyph {
            inset: [301, 18],
            size: [19, 19],
            rgba: include_bytes!("../assets/repair-1.28/c8.reg_organizer.pencil.rgba"),
        },
        "c8.dismpp.pencil" => Glyph {
            inset: [300, 18],
            size: [20, 19],
            rgba: include_bytes!("../assets/repair-1.28/c8.dismpp.pencil.rgba"),
        },
        "c8.win11debloat.pencil" => Glyph {
            inset: [299, 18],
            size: [20, 20],
            rgba: include_bytes!("../assets/repair-1.28/c8.win11debloat.pencil.rgba"),
        },
        "c8.windows_repair_toolbox.pencil" => Glyph {
            inset: [300, 17],
            size: [19, 19],
            rgba: include_bytes!("../assets/repair-1.28/c8.windows_repair_toolbox.pencil.rgba"),
        },
        "c8.optimizer.icon" => Glyph {
            inset: [24, 6],
            size: [30, 43],
            rgba: include_bytes!("../assets/repair-1.28/c8.optimizer.icon.rgba"),
        },
        "c8.optimizer.pencil" => Glyph {
            inset: [300, 18],
            size: [19, 19],
            rgba: include_bytes!("../assets/repair-1.28/c8.optimizer.pencil.rgba"),
        },
        "c1.dism.icon" => Glyph {
            inset: [20, 16],
            size: [53, 52],
            rgba: include_bytes!("../assets/repair-1.28/c1.dism.icon.rgba"),
        },
        "c1.sfc.icon" => Glyph {
            inset: [32, 16],
            size: [47, 54],
            rgba: include_bytes!("../assets/repair-1.28/c1.sfc.icon.rgba"),
        },
        "c1.chkdsk.icon" => Glyph {
            inset: [16, 19],
            size: [73, 57],
            rgba: include_bytes!("../assets/repair-1.28/c1.chkdsk.icon.rgba"),
        },
        "c1.vol0.icon" => Glyph {
            inset: [25, 19],
            size: [42, 40],
            rgba: include_bytes!("../assets/repair-1.28/c1.vol0.icon.rgba"),
        },
        "c1.vol1.icon" => Glyph {
            inset: [22, 22],
            size: [56, 38],
            rgba: include_bytes!("../assets/repair-1.28/c1.vol1.icon.rgba"),
        },
        "c1.vol1.tick" => Glyph {
            inset: [290, 24],
            size: [30, 31],
            rgba: include_bytes!("../assets/repair-1.28/c1.vol1.tick.rgba"),
        },
        "c1.run.icon" => Glyph {
            inset: [242, 13],
            size: [26, 26],
            rgba: include_bytes!("../assets/repair-1.28/c1.run.icon.rgba"),
        },
        "c2.cache.icon" => Glyph {
            inset: [24, 8],
            size: [31, 33],
            rgba: include_bytes!("../assets/repair-1.28/c2.cache.icon.rgba"),
        },
        "c2.deep.icon" => Glyph {
            inset: [17, 4],
            size: [39, 40],
            rgba: include_bytes!("../assets/repair-1.28/c2.deep.icon.rgba"),
        },
        "c2.repair.icon" => Glyph {
            inset: [23, 12],
            size: [33, 29],
            rgba: include_bytes!("../assets/repair-1.28/c2.repair.icon.rgba"),
        },
        "c4.space.icon" => Glyph {
            inset: [19, 14],
            size: [37, 35],
            rgba: include_bytes!("../assets/repair-1.28/c4.space.icon.rgba"),
        },
        "c4.thumbs.icon" => Glyph {
            inset: [20, 15],
            size: [36, 33],
            rgba: include_bytes!("../assets/repair-1.28/c4.thumbs.icon.rgba"),
        },
        "c4.winsxs.icon" => Glyph {
            inset: [19, 14],
            size: [37, 35],
            rgba: include_bytes!("../assets/repair-1.28/c4.winsxs.icon.rgba"),
        },
        "c4.old.icon" => Glyph {
            inset: [19, 15],
            size: [37, 32],
            rgba: include_bytes!("../assets/repair-1.28/c4.old.icon.rgba"),
        },
        "c5.programs.icon" => Glyph {
            inset: [24, 5],
            size: [38, 42],
            rgba: include_bytes!("../assets/repair-1.28/c5.programs.icon.rgba"),
        },
        "c6.history.icon" => Glyph {
            inset: [14, 10],
            size: [25, 25],
            rgba: include_bytes!("../assets/repair-1.28/c6.history.icon.rgba"),
        },
        "c6.expand.icon" => Glyph {
            inset: [16, 18],
            size: [18, 10],
            rgba: include_bytes!("../assets/repair-1.28/c6.expand.icon.rgba"),
        },
        "c6.stop.icon" => Glyph {
            inset: [21, 12],
            size: [18, 17],
            rgba: include_bytes!("../assets/repair-1.28/c6.stop.icon.rgba"),
        },
        _ => return None,
    };
    Some(value)
}
