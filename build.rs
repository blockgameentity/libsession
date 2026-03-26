use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let src_dir = manifest_dir.join("libsession-util");
    let build_dir = src_dir.join("build-rs");

    let is_windows = cfg!(target_os = "windows");

    // Check for the correct library file depending on platform
    let lib_marker = if is_windows {
        build_dir.join("src").join("session-config.lib")
    } else {
        build_dir.join("src").join("libsession-config.a")
    };

    // Build libsession-util if not already built
    if !lib_marker.exists() {
        std::fs::create_dir_all(&build_dir).unwrap();

        let mut cmake = Command::new("cmake");
        cmake
            .current_dir(&build_dir)
            .arg(&src_dir)
            .args(["-G", "Unix Makefiles"])
            .args(["-DBUILD_SHARED_LIBS=OFF"])
            .args(["-DSTATIC_BUNDLE=ON"])
            .args(["-DSTATIC_LIBSTD=OFF"])
            .args(["-DWITH_TESTS=OFF"])
            .args(["-DENABLE_NETWORKING=OFF"])
            .args(["-DUSE_LTO=OFF"])
            .args(["-DCMAKE_BUILD_TYPE=Release"])
            .env_remove("TARGET")
            .env_remove("HOST");

        if is_windows {
            // Windows: use clang targeting MSVC runtime
            cmake
                .args(["-DCMAKE_C_COMPILER=clang"])
                .args(["-DCMAKE_CXX_COMPILER=clang++"])
                .args([
                    "-DCMAKE_C_FLAGS=-march=native -D_DLL -D_MT -Xclang --dependent-lib=msvcrt",
                ])
                .args([
                    "-DCMAKE_CXX_FLAGS=-march=native -D_DLL -D_MT -Xclang --dependent-lib=msvcrt",
                ])
                .env_remove("CC")
                .env_remove("CXX")
                .env_remove("CFLAGS")
                .env_remove("CXXFLAGS");
        } else {
            // Unix/WSL: use default system compiler
            cmake
                .args(["-DCMAKE_C_FLAGS=-march=native"])
                .args(["-DCMAKE_CXX_FLAGS=-march=native"]);
        }

        let status = cmake.status().expect("Failed to run cmake configure");
        assert!(status.success(), "cmake configure failed");

        let jobs = std::thread::available_parallelism()
            .map(|n| n.get().to_string())
            .unwrap_or_else(|_| "4".to_string());

        let mut make = Command::new("make");
        make.current_dir(&build_dir).arg(format!("-j{jobs}"));

        if is_windows {
            make.env_remove("CC")
                .env_remove("CXX")
                .env_remove("CFLAGS")
                .env_remove("CXXFLAGS");
        }

        let status = make.status().expect("Failed to run make");
        assert!(status.success(), "make failed");
    }

    // Link paths
    let lib_dirs = [
        build_dir.join("src"),
        build_dir.join("proto"),
        build_dir.join("external/libsodium-internal"),
        build_dir.join("external/protobuf"),
        build_dir.join("external/zstd/build/cmake/lib"),
        build_dir.join("external/simdutf/src"),
        build_dir.join("external/session-router/external/oxen-libquic/external/oxen-logging"),
        build_dir
            .join("external/session-router/external/oxen-libquic/external/oxen-logging/fmt"),
        build_dir
            .join("external/session-router/external/oxen-libquic/external/oxen-logging/spdlog"),
    ];

    for dir in &lib_dirs {
        println!("cargo:rustc-link-search=native={}", dir.display());
    }

    // Libraries in dependency order
    println!("cargo:rustc-link-lib=static=session-config");
    println!("cargo:rustc-link-lib=static=session-crypto");
    println!("cargo:rustc-link-lib=static=session-util");
    println!("cargo:rustc-link-lib=static=session-protos");
    println!("cargo:rustc-link-lib=static=sodium-internal");
    println!("cargo:rustc-link-lib=static=protobuf-lite");
    if is_windows {
        println!("cargo:rustc-link-lib=static=zstd_static");
    } else {
        println!("cargo:rustc-link-lib=static=zstd");
    }
    println!("cargo:rustc-link-lib=static=simdutf");
    println!("cargo:rustc-link-lib=static=version");
    println!("cargo:rustc-link-lib=static=oxen-logging");
    println!("cargo:rustc-link-lib=static=fmt");
    println!("cargo:rustc-link-lib=static=spdlog");

    // On macOS, fmt is typically installed via Homebrew; add its lib path
    if cfg!(target_os = "macos") {
        let homebrew_prefix = Command::new("brew")
            .args(["--prefix", "fmt"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| "/opt/homebrew/opt/fmt".to_string());
        println!("cargo:rustc-link-search=native={}/lib", homebrew_prefix);
    }

    // System libraries
    if cfg!(target_env = "msvc") {
        // Clang on MSVC uses the MSVC C++ runtime (linked automatically)
    } else if cfg!(target_os = "macos") {
        println!("cargo:rustc-link-lib=c++");
    } else {
        println!("cargo:rustc-link-lib=stdc++");
    }

    // Only rebuild if build script or wrapper changes
    println!("cargo:rerun-if-changed=src/wrapper.h");
    println!("cargo:rerun-if-changed=build.rs");

    // Generate bindings
    let include_path = src_dir.join("include");

    let bindings = bindgen::Builder::default()
        .header("src/wrapper.h")
        .clang_arg(format!("-I{}", include_path.display()))
        .clang_arg("-DLIBSESSION_EXPORT=")
        .clang_arg("-DLIBSESSION_C_API=")
        .clang_arg("-DLIBSESSION_WARN_UNUSED=")
        .allowlist_function("groups_info_init")
        .allowlist_function("groups_info_set_name")
        .allowlist_function("groups_members_init")
        .allowlist_function("groups_members_get_or_construct")
        .allowlist_function("groups_members_set")
        .allowlist_function("groups_members_set_invite_sent")
        .allowlist_function("groups_members_set_invite_not_sent")
        .allowlist_function("groups_members_set_invite_accepted")
        .allowlist_function("groups_keys_init")
        .allowlist_function("groups_keys_free")
        .allowlist_function("groups_keys_rekey")
        .allowlist_function("groups_keys_key_supplement")
        .allowlist_function("groups_keys_swarm_make_subaccount")
        .allowlist_function("groups_keys_is_admin")
        .allowlist_function("groups_keys_swarm_subaccount_token")
        .allowlist_function("config_free")
        .allowlist_function("config_push")
        .allowlist_function("config_needs_push")
        .allowlist_function("config_dump")
        .allowlist_function("config_merge")
        .allowlist_function("session_id_is_valid")
        .allowlist_function("session_ed25519_key_pair_seed")
        .allowlist_function("session_ed25519_sign")
        .allowlist_function("session_to_curve25519_pubkey")
        .allowlist_function("session_to_curve25519_seckey")
        .allowlist_function("session_encrypt_for_recipient_deterministic")
        .allowlist_function("session_decrypt_incoming")
        .allowlist_function("groups_info_get_name")
        .allowlist_function("user_groups_init")
        .allowlist_function("user_groups_size")
        .allowlist_function("user_groups_size_groups")
        .allowlist_function("user_groups_size_communities")
        .allowlist_function("user_groups_size_legacy_groups")
        .allowlist_function("user_groups_iterator_new")
        .allowlist_function("user_groups_iterator_new_groups")
        .allowlist_function("user_groups_iterator_new_communities")
        .allowlist_function("user_groups_iterator_new_legacy_groups")
        .allowlist_function("user_groups_iterator_done")
        .allowlist_function("user_groups_iterator_advance")
        .allowlist_function("user_groups_iterator_free")
        .allowlist_function("user_groups_it_is_group")
        .allowlist_function("user_groups_it_is_community")
        .allowlist_function("user_groups_it_is_legacy_group")
        .allowlist_type("config_object")
        .allowlist_type("config_string_list")
        .allowlist_type("config_group_keys")
        .allowlist_type("config_group_member")
        .allowlist_type("config_push_data")
        .allowlist_type("GROUP_MEMBER_STATUS")
        .allowlist_type("user_profile_pic")
        .allowlist_type("ugroups_group_info")
        .allowlist_type("ugroups_community_info")
        .allowlist_type("ugroups_legacy_group_info")
        .allowlist_type("user_groups_iterator")
        .allowlist_type("CONVO_NOTIFY_MODE")
        .generate()
        .expect("Unable to generate bindings");

    let out_path = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out_path.join("bindings.rs"))
        .expect("Couldn't write bindings!");
}
