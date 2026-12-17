//! Genuine egui pixels rendered offscreen on Microsoft WARP. No host window/input.
use super::v11_tests::{
    BENCHMARK_270K_PASSPORT, benchmark_add_button, pointer_button, visible_benchmark_text,
};
use super::*;
use eframe::{egui_wgpu, wgpu};
use std::sync::mpsc;
use std::{
    future::Future,
    io::Write,
    task::{Context, Poll, Wake, Waker},
};
fn wait<F: Future>(future: F) -> F::Output {
    struct ThreadWake(std::thread::Thread);
    impl Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark()
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark()
        }
    }
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut ctx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut ctx) {
            Poll::Ready(v) => return v,
            Poll::Pending => std::thread::park_timeout(Duration::from_millis(100)),
        }
    }
}
fn png(path: &std::path::Path, width: u32, height: u32, pixels: &[u8]) {
    fn crc(bytes: &[u8]) -> u32 {
        let mut c = !0u32;
        for b in bytes {
            c ^= *b as u32;
            for _ in 0..8 {
                c = (c >> 1) ^ if c & 1 != 0 { 0xedb88320 } else { 0 }
            }
        }
        !c
    }
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(bytes);
        let mut both = kind.to_vec();
        both.extend_from_slice(bytes);
        out.extend_from_slice(&crc(&both).to_be_bytes());
    }
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header = width.to_be_bytes().to_vec();
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &header);
    let mut z = flate2::write::ZlibEncoder::new(vec![], flate2::Compression::default());
    for row in pixels.chunks_exact(width as usize * 4) {
        z.write_all(&[0]).unwrap();
        z.write_all(row).unwrap();
    }
    chunk(&mut out, b"IDAT", &z.finish().unwrap());
    chunk(&mut out, b"IEND", &[]);
    std::fs::write(path, out).unwrap();
}
#[test]
#[ignore = "Offscreen genuine egui AI analysis, synthetic response only"]
fn ai_analysis_dpi_screenshots() {
    let evidence = PathBuf::from(std::env::var("WSD_AI_EVIDENCE").unwrap());
    let mut app = WinStateDiagApp::default();
    let scene = std::env::var("WSD_AI_QA_STATE").unwrap_or("preview".into());
    if scene == "crypto-details" {
        app.language = Language::Ru;
        app.seed_qa_scene("crypto-details");
    }
    let source = evidence.join("Синтетический отчёт.txt");
    std::fs::write(&source,"EXPC WinDiag — синтетический контроль UI\nClient: SyntheticClient\nComputerName: TEST-PC-123\nBoard: PRO H610M-G DDR4\nCPU: Intel Core i7-12700\nBIOS version: 1.R0\nSFC INTEGRITY_VIOLATIONS — источник SFC.txt\nDISM CLEAN\nEventID 41: неожиданное завершение работы, причина не установлена\nVSS: данных недостаточно\nТЕСТОВЫЙ ПРЕДПРОСМОТР: не результат OpenAI").unwrap();
    let prepared = crate::ai_analysis::prepare(
        crate::ai_analysis::Source::Txt(source.clone()),
        vec![],
        &AtomicBool::new(false),
    )
    .unwrap();
    app.ai_analysis.open = scene != "a6";
    app.ai_analysis.prepared = Some(prepared);
    app.ai_analysis.message = "Текст подготовлен. Проверь копию перед отправкой.".into();
    if scene == "result" {
        app.ai_analysis.result_tab = true;
        app.ai_analysis.result = Some((crate::ai_analysis::Analysis{archive_sha256:None, facts: Default::default(),
            sections:["ТЕСТОВЫЙ ОТВЕТ, не OpenAI. Требуется проверка целостности Windows.".into(),"ATTENTION: SFC INTEGRITY_VIOLATIONS, источник SFC.txt. Событие 41 — контекст без доказанной причины.".into(),"Факт: SFC обнаружил нарушения. Гипотеза о причине требует проверки CBS. VSS: данных недостаточно.".into(),"1. Сверить первичный SFC.txt и CBS. 2. После явного решения пользователя повторить проверку. Ремонт автоматически не выполнялся.".into(),"Компьютер требует проверки целостности Windows; причина выключения не установлена.".into()],
            raw_partial:None,model:"synthetic-model".into(),requested_model:"gpt-4.1-mini".into(),usage:Some(crate::ai_analysis::Usage{input:123,output:45,total:168}),incomplete:false,created_at:"2026-11-19 · MOCK".into()},source.clone()));
    }
    if let Ok(path) = std::env::var("WSD_V111_FIELD_ZIP") {
        let (text, _) = crate::ai_export::analysis_session(
            &crate::ai_export::Input::zip(path.into()),
            &AtomicBool::new(false),
        )
        .unwrap();
        let facts = crate::report_facts::Facts::parse(&text);
        if let Some((a, _)) = &mut app.ai_analysis.result {
            a.facts = facts.clone();
        }
        if scene == "benchmark" {
            app.passport = Some(Ok(crate::passport::Passport {
                cpu: facts.cpu.clone(),
                board: facts.board.clone(),
                bios: facts.bios.clone(),
                ram: facts.ram.clone(),
                windows: facts.windows.clone(),
                ..Default::default()
            }));
        }
        if scene == "result" {
            let poster = crate::poster::create(&facts, None, &source, true).unwrap();
            println!("LOCAL_POSTER={}", poster.path.display());
        }
    }
    if let Ok(capture) = std::env::var("WSD_POWERLAB_CAPTURE") {
        for line in std::fs::read_to_string(capture).unwrap().lines() {
            let j = powerlab_core::json::Json::parse(line).unwrap();
            if let Ok(sample) = powerlab_core::ipc::sample_from_json(j.get("sample").unwrap_or(&j))
            {
                app.powerlab.replay_sample(sample);
            }
        }
        app.sensors = Some(app.powerlab.b3_snapshot());
    }
    if scene == "b3" {
        app.page = Page::Hardware;
        app.ai_analysis.open = false;
    }
    if scene.starts_with("benchmark") {
        app.ai_analysis.open = false;
        if scene.starts_with("benchmark-270k") {
            app.passport = Some(Ok(
                crate::passport::parse_output(BENCHMARK_270K_PASSPORT).unwrap()
            ));
        } else if app.passport.is_none() || scene != "benchmark" {
            let cpu = match scene.as_str() {
                "benchmark-amd" => "AMD Ryzen 7 9700X 8-Core Processor",
                "benchmark-budget" => "Intel(R) Celeron(R) G6900",
                "benchmark-unscored" => "AMD Ryzen 3 4100 · 4C/8T",
                _ => "11th Gen Intel(R) Core(TM) i7-11700K @ 3.60GHz",
            };
            app.passport = Some(Ok(crate::passport::Passport {
                cpu: cpu.into(),
                board: "CPU QA".into(),
                bios: "Fixture".into(),
                ..Default::default()
            }));
        }
    }
    if scene == "powerlab" {
        app.powerlab.open = true;
    }
    if scene.starts_with("repair-") {
        app.page = Page::Repair;
        app.ai_analysis.open = false;
        app.language = if scene.ends_with("-en") {
            Language::En
        } else {
            Language::Ru
        };
    }
    if scene.contains("c8") {
        app.repair_center.tools.fixture_root = Some(PathBuf::from(
            std::env::var_os("WSD_C8_KIT").expect("supplied local C8 kit"),
        ));
    }
    let layout_page = match scene.as_str() {
        "layout-a" => Some(Page::Diagnostics),
        "layout-b" => Some(Page::Hardware),
        "layout-c" => Some(Page::Repair),
        _ => None,
    };
    if let Some(page) = layout_page {
        app.page = page;
        app.ai_analysis.open = false;
        if page == Page::Repair {
            app.repair_center.tools.fixture_root = Some(PathBuf::from(
                std::env::var_os("WSD_C8_KIT").expect("supplied local C8 kit"),
            ));
        }
    }
    if scene.contains("c4") {
        let root = evidence.join(format!(
            "c4-fixture-{scene}-{}",
            crate::repair::operation_id()
        ));
        let mut scan = c4::test_inventory(&root);
        let space = &mut app.repair_center.space;
        scan.root = PathBuf::from(r"C:\");
        for (i, node) in scan.nodes.iter().enumerate() {
            if matches!(node.name.to_str(), Some("Temp" | "nested")) {
                space.expanded.insert(i);
            }
        }
        space.volumes = vec![
            c4::Volume {
                info: String::new(),
                root: PathBuf::from(r"C:\"),
                capacity: Some((75 << 30, 33 << 30)),
            },
            c4::Volume {
                info: String::new(),
                root: PathBuf::from(r"D:\"),
                capacity: Some((24 << 30, 107 << 30)),
            },
        ];
        space.scan = Some(scan.into());
        space.open = true;
        space.refresh_rows();
    }
    if scene.starts_with("about-") {
        app.ai_analysis.open = false;
        app.language = if scene.ends_with("-ru") {
            Language::Ru
        } else {
            Language::En
        };
        app.about.open = true;
        app.about.preview_release(scene.starts_with("about-live-"));
    }
    if matches!(scene.as_str(), "poster" | "print-preview") {
        let zip =
            PathBuf::from(std::env::var_os("WSD_V112_POSTER_ZIP").expect("replay source ZIP"));
        let before = crate::content_hash::sha256(std::fs::File::open(&zip).unwrap()).unwrap();
        let document = crate::poster::sample_from_zip(&zip, &evidence).unwrap();
        assert_eq!(
            before,
            crate::content_hash::sha256(std::fs::File::open(&zip).unwrap()).unwrap()
        );
        println!(
            "POSTER_FIELD_REPLAY pages={} source_unchanged=true sha256={before}",
            document.light.len()
        );
        app.ai_analysis.open = false;
        app.client_report.poster_open = scene == "poster";
        app.client_report.print_open = scene == "print-preview";
        app.client_report.poster = Some(document);
    }
    let mut descriptor = wgpu::InstanceDescriptor::new_without_display_handle();
    descriptor.backends = wgpu::Backends::DX12;
    let instance = wgpu::Instance::new(descriptor);
    let adapters = wait(instance.enumerate_adapters(wgpu::Backends::DX12));
    let adapter = adapters
        .into_iter()
        .find(|a| a.get_info().device_type == wgpu::DeviceType::Cpu)
        .expect("Microsoft WARP is required; never silently choose a vendor adapter");
    println!("OFFSCREEN adapter={:?}", adapter.get_info());
    let (device, queue) = wait(adapter.request_device(&wgpu::DeviceDescriptor::default())).unwrap();
    let sizes = if matches!(scene.as_str(), "a6" | "b3")
        || scene.starts_with("repair-")
        || scene.starts_with("layout-")
    {
        vec![
            (1., "100", 1378., 1172.),
            (1.25, "125", 1378., 1172.),
            (1.5, "150", 1378., 1172.),
        ]
    } else {
        vec![
            (1., "100", 1448., 1086.),
            (1.25, "125", 1448., 1086.),
            (1.5, "150", 1448., 1086.),
            (1., "narrow", 760., 640.),
        ]
    };
    let filter_dpi = std::env::var("WSD_QA_DPI").ok();
    for (dpi, name, logical_w, logical_h) in sizes {
        if filter_dpi.as_deref().is_some_and(|chosen| chosen != name) {
            continue;
        }
        // This capture shows both additions from the visible ranked rows.
        if scene == "benchmark-270k-table" && name == "narrow" {
            continue;
        }
        if scene.starts_with("benchmark") {
            // Each DPI run replays an independent interaction sequence.
            app.client_report.benchmark = Default::default();
            app.apply(Action::OpenCpuBenchmark);
        }
        let context = egui::Context::default();
        crate::app::apply_theme(&context);
        crate::ui::fonts::install(&context);
        // Match production root fitting; rendering an unscaled 1376-point header
        // into a 1000-point test canvas would invent clipping absent from fit_scale.
        let fit = if scene == "a6" && name == "narrow" {
            crate::ui::fit_pixels_per_point(logical_w, logical_h)
                .max(crate::ui::MIN_PIXELS_PER_POINT)
        } else {
            1.
        };
        context.set_pixels_per_point(dpi * fit);
        context.all_styles_mut(|style| style.animation_time = 0.);
        let mut renderer = egui_wgpu::Renderer::new(
            &device,
            wgpu::TextureFormat::Rgba8Unorm,
            egui_wgpu::RendererOptions::PREDICTABLE,
        );
        let width = (logical_w * dpi) as u32;
        let height = (logical_h * dpi) as u32;
        let texture = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("AI analysis offscreen"),
            size: wgpu::Extent3d {
                width,
                height,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Rgba8Unorm,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC,
            view_formats: &[],
        });
        let mut catalog_state = matches!(scene.as_str(), "benchmark-catalog" | "benchmark-mobile")
            .then(|| crate::ui::cpu_benchmark::catalog_capture_state(scene == "benchmark-mobile"));
        let comparison = scene == "benchmark-270k-table";
        let frames = if comparison {
            23
        } else if scene.contains("c8") {
            20
        } else {
            8
        };
        let mut target = egui::Pos2::ZERO;
        for frame_index in 0..frames {
            let mut input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(logical_w / fit, logical_h / fit),
                )),
                ..Default::default()
            };
            if (frame_index == 1 && (scene == "b3-bottom" || scene == "running-bottom"))
                || (scene.starts_with("repair-c8") && matches!(frame_index, 1 | 3 | 5 | 7 | 9 | 11))
            {
                input
                    .events
                    .push(egui::Event::PointerMoved(if scene.contains("c8") {
                        egui::pos2(logical_w - 112., logical_h - 125.)
                    } else {
                        egui::pos2(200., 500.)
                    }));
                input.events.push(egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    phase: egui::TouchPhase::Move,
                    delta: egui::vec2(0., -3000.),
                    modifiers: Default::default(),
                });
            }
            if scene.contains("c8") && frame_index == 12 {
                input.events.push(egui::Event::PointerGone);
            }
            if comparison {
                input.events = match frame_index {
                    3 | 8 | 17 => vec![egui::Event::PointerMoved(target)],
                    4 | 9 | 18 => pointer_button(target, true),
                    5 | 10 | 19 => pointer_button(target, false),
                    13 => vec![
                        egui::Event::PointerMoved(target),
                        egui::Event::MouseWheel {
                            unit: egui::MouseWheelUnit::Point,
                            delta: egui::vec2(0., -980.),
                            phase: egui::TouchPhase::Move,
                            modifiers: Default::default(),
                        },
                    ],
                    _ => vec![],
                };
            }
            input.time = Some(frame_index as f64 * 0.25);
            context.set_embed_viewports(true);
            let mut output = context.run_ui(input, |ui| {
                if scene == "a6" || scene == "b3" || layout_page.is_some() {
                    let mut vm = if layout_page.is_some() {
                        crate::ui::fixture::master_vm_in(app.language)
                    } else {
                        app.build_vm(0., 0.)
                    };
                    if let Some(page) = layout_page {
                        vm.page = page;
                        vm.computer_name = "QA-PC".into();
                    }
                    let mut actions = vec![];
                    let mut controls = Controls {
                        client_name: &mut app.client_name,
                        mode: &mut app.mode,
                        deep_checks: &mut app.deep_checks,
                        include_hardware: &mut app.include_hardware,
                        benchmark_path: &mut app.benchmark_path,
                    };
                    let origin = if layout_page.is_some() {
                        egui::pos2(
                            ((logical_w - CANVAS_W) * 0.5).floor(),
                            ((logical_h - CANVAS_H) * 0.5).floor(),
                        )
                    } else {
                        egui::Pos2::ZERO
                    };
                    dashboard::draw(ui, origin, &vm, &mut controls, &mut actions);
                    if layout_page == Some(Page::Repair) {
                        app.repair_center_page(&context);
                    }
                } else if scene.starts_with("layout-c8") {
                    egui::CentralPanel::default().show(ui, |ui| {
                        ui.set_max_width(1320.);
                        ui.style_mut().spacing.item_spacing = egui::vec2(8., 8.);
                        ui::paint::panel_action_style(
                            ui.style_mut(),
                            ui::paint::ButtonKind::Secondary,
                        );
                        let bounds = rg::Rect::new(0, 0, ui.available_width() as i32, 774);
                        let origin = ui.cursor().min;
                        let _ = draw_c8(ui, &mut app.repair_center.tools, bounds, origin, true);
                    });
                } else if let Some(state) = &mut catalog_state {
                    egui::CentralPanel::default().show(ui, |ui| {
                        crate::ui::cpu_benchmark::draw(
                            ui,
                            state,
                            true,
                            ["Intel Core Ultra 7 270K Plus · 24C/24T", "CPU QA", "1.0"],
                            false,
                        );
                    });
                } else if scene.starts_with("benchmark")
                    || matches!(scene.as_str(), "poster" | "print-preview")
                {
                    app.client_report_windows(&context);
                } else if scene.starts_with("about-") {
                    app.about.show(&context, scene.ends_with("-ru"));
                } else if scene == "crypto-details" {
                    app.crypto_details_window(&context);
                } else if scene.starts_with("repair-") {
                    app.repair_center_page(&context);
                } else if scene == "powerlab" {
                    app.powerlab.window(&context, "NOT_TESTED", false, "");
                } else {
                    app.ai_analysis_window(&context);
                }
            });
            if comparison {
                let position = |value| {
                    visible_benchmark_text(&output, value)
                        .unwrap_or_else(|| {
                            panic!("missing {value} in {scene}/{name}/{frame_index}")
                        })
                        .center()
                };
                match frame_index {
                    2 => {
                        position("614,3 · 100 %");
                        target = benchmark_add_button(&output, "AMD Ryzen 9 9950X3D").unwrap();
                    }
                    7 => {
                        position("Выбрано 1 из 5");
                        target = benchmark_add_button(&output, "Intel Core Ultra 9 285K").unwrap();
                    }
                    12 => {
                        position("Выбрано 2 из 5");
                        position("642,8");
                        position("558,4");
                        target = position("614,3 · 100 %");
                    }
                    16 => {
                        assert!(visible_benchmark_text(&output, "614,3 · 100 %").is_none());
                        target = position("К моему CPU");
                    }
                    _ => {}
                }
            }
            if frame_index == frames - 1 {
                if scene == "crypto-details" || scene.starts_with("about-") {
                    fn outline_bounds(shape: &egui::Shape) -> Option<egui::Rect> {
                        match shape {
                            egui::Shape::Rect(rect)
                                if rect.stroke == ACTIVE_DIAGNOSTICS_STROKE
                                    && rect.rect.width() > 300.0
                                    && rect.rect.height() > 180.0 =>
                            {
                                Some(shape.visual_bounding_rect())
                            }
                            egui::Shape::Vec(shapes) => shapes.iter().find_map(outline_bounds),
                            _ => None,
                        }
                    }
                    let (bounds, clip) = output
                        .shapes
                        .iter()
                        .find_map(|paint| {
                            outline_bounds(&paint.shape).map(|bounds| (bounds, paint.clip_rect))
                        })
                        .unwrap_or_else(|| panic!("missing outline in {scene}/{name}"));
                    assert!(
                        clip.contains_rect(bounds)
                            && context.content_rect().shrink(1.0).contains_rect(bounds),
                        "clipped outline in {scene}/{name}: {bounds:?}"
                    );
                }
                let expected: &[&str] = match scene.as_str() {
                    "crypto-details" => &[i18n::RU.crypto_details_title],
                    "about-ru" | "about-live-ru" => &[
                        "Что нового",
                        "Установлена",
                        "Последний стабильный выпуск",
                        "Проверить обновления",
                        "Скопировать сведения",
                        "Лицензии",
                    ],
                    "about-en" | "about-live-en" => &[
                        "What's new",
                        "Installed",
                        "Latest stable release",
                        "Check for updates",
                        "Copy details",
                        "Licenses",
                    ],
                    "benchmark" => &["Core i7-11700K", "Blender · CPU-рендеринг", "Ваш CPU"],
                    "benchmark-270k" => {
                        &["Intel Core Ultra 7 270K Plus", "Ваш CPU", "614,3 · 100 %"]
                    }
                    "benchmark-270k-table" => &[
                        "614,3 · 100 %",
                        "Выбрано 2 из 5",
                        "Характеристика",
                        "614,3",
                        "642,8",
                        "558,4",
                        "100 %",
                        "104,6 %",
                        "90,9 %",
                    ],
                    "benchmark-mobile" => &[
                        "Мобильные",
                        "Мой процессор",
                        "Выбрано 2 из 6",
                        "Intel Core i5-1235U",
                        "AMD Ryzen 5 7530U",
                        "63,8",
                        "80,3",
                        "79,5 %",
                        "100 %",
                        "55,9–103,8",
                    ],
                    "benchmark-catalog" => &[
                        "Intel Core Ultra 7 270K Plus",
                        "Intel Core i7-12700",
                        "Intel Core i7-14700K",
                        "AMD Ryzen 9 9950X3D",
                        "40 МБ",
                        "12 МБ",
                        "28 МБ",
                        "125 Вт · Intel",
                        "250 Вт · Intel",
                        "65 Вт · Intel",
                        "180 Вт · Intel",
                        "253 Вт · Intel",
                        "170 Вт · AMD",
                        "200 Вт · AMD",
                        "7200 CUDIMM",
                        "—",
                    ],
                    "benchmark-amd" => &["Ryzen 7 9700X", "Blender · CPU-рендеринг"],
                    "benchmark-budget" => &["Celeron G6900", "Blender · CPU-рендеринг"],
                    "benchmark-unscored" => &[
                        "Ryzen 3 4100",
                        "Без оценки",
                        "Ваш CPU · Нет сопоставимого замера Blender",
                    ],
                    "poster" => &["Тёмный", "Светлый", "Печать"],
                    "print-preview" => &["Выбрать принтер", "Отмена"],
                    _ => &[],
                };
                fn visible(shape: &egui::Shape, clip: egui::Rect, expected: &str) -> bool {
                    match shape {
                        egui::Shape::Text(t) => {
                            clip.intersects(shape.visual_bounding_rect())
                                && t.galley.text().contains(expected)
                        }
                        egui::Shape::Vec(items) => {
                            items.iter().any(|item| visible(item, clip, expected))
                        }
                        _ => false,
                    }
                }
                for label in expected {
                    assert!(
                        output
                            .shapes
                            .iter()
                            .any(|s| visible(&s.shape, s.clip_rect, label)),
                        "missing {label} in {scene}/{name}"
                    );
                }
            }
            for (id, delta) in &output.textures_delta.set {
                for image in delta {
                    renderer.update_texture(&device, &queue, *id, image);
                }
            }
            // Every input frame is evaluated. In this sequence only the
            // final frame needs GPU work for the screenshot.
            if comparison && frame_index + 1 < frames {
                for id in &output.textures_delta.free {
                    renderer.free_texture(id);
                }
                output.textures_delta.clear();
                continue;
            }
            let jobs = context.tessellate(output.shapes, output.pixels_per_point);
            let screen = egui_wgpu::ScreenDescriptor {
                size_in_pixels: [width, height],
                pixels_per_point: output.pixels_per_point,
            };
            let mut encoder = device.create_command_encoder(&Default::default());
            let commands = renderer.update_buffers(&device, &queue, &mut encoder, &jobs, &screen);
            let view = texture.create_view(&Default::default());
            {
                let pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                    label: Some("AI analysis pixels"),
                    color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                        view: &view,
                        depth_slice: None,
                        resolve_target: None,
                        ops: wgpu::Operations {
                            load: wgpu::LoadOp::Clear(wgpu::Color {
                                r: 0.02,
                                g: 0.04,
                                b: 0.08,
                                a: 1.,
                            }),
                            store: wgpu::StoreOp::Store,
                        },
                    })],
                    depth_stencil_attachment: None,
                    timestamp_writes: None,
                    occlusion_query_set: None,
                    multiview_mask: None,
                });
                renderer.render(&mut pass.forget_lifetime(), &jobs, &screen);
            }
            queue.submit(commands.into_iter().chain(Some(encoder.finish())));
            for id in &output.textures_delta.free {
                renderer.free_texture(id);
            }
            output.textures_delta.clear();
        }
        let stride = (width * 4).div_ceil(256) * 256;
        let buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size: (stride * height) as u64,
            usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });
        let mut encoder = device.create_command_encoder(&Default::default());
        encoder.copy_texture_to_buffer(
            texture.as_image_copy(),
            wgpu::TexelCopyBufferInfo {
                buffer: &buffer,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(stride),
                    rows_per_image: None,
                },
            },
            texture.size(),
        );
        queue.submit(Some(encoder.finish()));
        let (tx, rx) = mpsc::channel();
        buffer.slice(..).map_async(wgpu::MapMode::Read, move |r| {
            let _ = tx.send(r);
        });
        device
            .poll(wgpu::PollType::Wait {
                submission_index: None,
                timeout: Some(Duration::from_secs(30)),
            })
            .unwrap();
        rx.recv_timeout(Duration::from_secs(30)).unwrap().unwrap();
        let bytes = buffer.slice(..).get_mapped_range().unwrap();
        let mut rgba = vec![];
        for row in bytes.chunks_exact(stride as usize) {
            rgba.extend_from_slice(&row[..width as usize * 4]);
        }
        png(
            &evidence.join(format!("{scene}-{name}.png")),
            width,
            height,
            &rgba,
        );
        drop(bytes);
        buffer.unmap();
    }
}
