add_rules("mode.debug", "mode.release")

local function nonempty(value)
    return value ~= nil and value ~= false and value ~= ""
end

local function llvm_major_from_prefix(prefix)
    if not nonempty(prefix) then
        return nil
    end
    local normalized = prefix:gsub("[/\\]+$", "")
    return normalized:match("llvm%-(%d+)$")
end

local function has_llvm_compilers(prefix, find_program)
    if not nonempty(prefix) then
        return false
    end
    local bindir = path.join(prefix, "bin")
    return find_program(path.join(bindir, "clang")) ~= nil and
           find_program(path.join(bindir, "clang++")) ~= nil
end

local function llvm_prefix_validation_error(prefix, major, find_program, find_library)
    if not nonempty(prefix) then
        return "No usable versioned LLVM installation was found under /usr/lib. " ..
               "Set --symcc_llvm_prefix and --symcc_llvm_major (or " ..
               "SYMCC_LLVM_PREFIX and SYMCC_LLVM_MAJOR) explicitly."
    end

    local clang = path.join(prefix, "bin", "clang")
    local clangxx = path.join(prefix, "bin", "clang++")
    if not has_llvm_compilers(prefix, find_program) then
        return string.format("Invalid SymCC LLVM prefix '%s': expected executable " ..
                             "compiler files at '%s' and '%s'.", prefix, clang, clangxx)
    end

    local plugin_header = path.join(prefix, "include", "llvm", "Passes", "PassPlugin.h")
    if not os.isfile(plugin_header) then
        return string.format("Invalid SymCC LLVM prefix '%s': required SymCC " ..
                             "development header '%s' was not found.",
                             prefix, plugin_header)
    end

    local major_number = nonempty(major) and tonumber(major) or nil
    if major_number and major_number >= 1 and major_number % 1 == 0 then
        local libdir = path.join(prefix, "lib")
        local link_name = "LLVM-" .. tostring(major_number)
        if not find_library(link_name, {libdir}) then
            return string.format("Invalid SymCC LLVM prefix '%s': expected a linkable " ..
                                 "LLVM %s library under '%s' (link name '%s').",
                                 prefix, tostring(major), libdir, link_name)
        end
    end
    return nil
end

local function detect_default_symcc_llvm(find_program, find_library)
    local candidates = {}
    for _, prefix in ipairs(os.dirs("/usr/lib/llvm-*")) do
        local major = llvm_major_from_prefix(prefix)
        if major then
            table.insert(candidates, {prefix = prefix, major = tonumber(major)})
        end
    end
    table.sort(candidates, function (left, right)
        return left.major > right.major
    end)

    for _, candidate in ipairs(candidates) do
        local major = tostring(candidate.major)
        if not llvm_prefix_validation_error(candidate.prefix, major,
                                            find_program, find_library) then
            return candidate.prefix, major
        end
    end

    return nil, nil
end

option("symcc_llvm_prefix")
    set_description("LLVM installation prefix for SymCC build/runtime alignment.")
    on_check(function (option)
        local find_program = import("lib.detect.find_program")
        local find_library = import("lib.detect.find_library")
        local value = option:value()
        if not nonempty(value) then
            local env_prefix = os.getenv("SYMCC_LLVM_PREFIX")
            local configured_major = get_config("symcc_llvm_major")
            local env_major = os.getenv("SYMCC_LLVM_MAJOR")
            if nonempty(env_prefix) then
                value = env_prefix
            elseif nonempty(configured_major) then
                value = path.join("/usr/lib", "llvm-" .. configured_major)
            elseif nonempty(env_major) then
                value = path.join("/usr/lib", "llvm-" .. env_major)
            else
                value = detect_default_symcc_llvm(find_program, find_library)
            end
            option:set_value(value)
        end
        local validation_major = get_config("symcc_llvm_major")
        if not nonempty(validation_major) then
            validation_major = os.getenv("SYMCC_LLVM_MAJOR")
        end
        if not nonempty(validation_major) then
            validation_major = llvm_major_from_prefix(value) or "18"
        end
        local validation_error = llvm_prefix_validation_error(value, validation_major,
                                                                find_program, find_library)
        if validation_error then
            raise(validation_error)
        end
    end)
option_end()

option("symcc_llvm_major")
    add_deps("symcc_llvm_prefix")
    set_description("LLVM major version for SymCC build/runtime alignment.")
    on_check(function (option)
        local value = option:value()
        if not nonempty(value) then
            value = os.getenv("SYMCC_LLVM_MAJOR") or
                    llvm_major_from_prefix(get_config("symcc_llvm_prefix")) or
                    "18"
            option:set_value(value)
        end
        local major = nonempty(value) and tonumber(value) or nil
        if not major or major < 1 or major % 1 ~= 0 then
            raise("Invalid SymCC LLVM major version '%s'; expected a positive integer.",
                  tostring(value))
        end
    end)
option_end()

local function symcc_llvm_prefix()
    return get_config("symcc_llvm_prefix") or ""
end

local function symcc_llvm_major()
    local value = get_config("symcc_llvm_major")
    return nonempty(value) and tonumber(value) or nil
end

local function symcc_llvm_bindir()
    return path.join(symcc_llvm_prefix(), "bin")
end

local function symcc_llvm_clang()
    return path.join(symcc_llvm_bindir(), "clang")
end

local function symcc_llvm_clangxx()
    return path.join(symcc_llvm_bindir(), "clang++")
end

set_toolset("cc", symcc_llvm_clang())
set_toolset("cxx", symcc_llvm_clangxx())
set_toolset("ld", symcc_llvm_clangxx())
set_toolset("sh", symcc_llvm_clangxx())

package("llvm")
    on_fetch(function (package, opt)
        local llvm_prefix = symcc_llvm_prefix()
        local llvm_major = symcc_llvm_major()
        return {
            version = tostring(llvm_major) .. ".x",
            sysincludedirs = path.join(llvm_prefix, "include"),
            includedirs = path.join(llvm_prefix, "include"),
            linkdirs = path.join(llvm_prefix, "lib"),
            links = "LLVM-" .. tostring(llvm_major)
        }
    end)
package_end()

add_requires("llvm", {system = true})
add_requires("z3", {system = true, optional = true})

option("backend")
    set_default("qsym")
    set_values("qsym", "simple")
    set_description("The symbolic backend to use.")
option_end()

option("target_32bit")
    set_default(false)
    set_description("Make the compiler work correctly with -m32")
option_end()

includes("runtime")
includes("util/symcc_fuzzing_cpp")
includes("gen_input")
includes("dnslab_core")

target("SymCC")
    set_kind("shared")
    -- Keep filename consistent with compiler/symcc.in (expects libsymcc.so).
    set_filename("libsymcc.so")
    add_files("compiler/*.cpp")
    add_packages("llvm")
    add_deps("SymCCRuntime_shared", {inherit = false})
    if has_config("target_32bit") then
        add_deps("SymCCRuntime32_shared", {inherit = false})
    end
    set_languages("c++17")
    
    add_cxxflags("-Wredundant-decls", "-Wcast-align", "-Wmissing-include-dirs", "-Wswitch-default", 
                 "-Wextra", "-Wall", "-Winvalid-pch", "-Wredundant-decls", "-Wformat=2", 
                 "-Wmissing-format-attribute", "-Wformat-nonliteral", "-Werror", "-Wno-error=deprecated-declarations")
    
    -- Mark nodelete to work around unload bug in upstream LLVM 5.0+
    add_ldflags("-Wl,-z,nodelete")

    on_load(function (target)
        local llvm = target:pkg("llvm")
        if llvm then
            -- We need to disable RTTI if LLVM is built without it, but xmake handles packages usually.
            -- However, the CMake script explicitly checks LLVM_ENABLE_RTTI.
            -- For now, we assume standard LLVM installation.
            target:add("cxflags", "-fno-rtti") 
        end
    end)

    after_build(function (target)
        import("core.project.config")
        local llvm_version_major = symcc_llvm_major()
         
        local clang_load_pass = ""
        if llvm_version_major < 13 then
            clang_load_pass = "-Xclang -load -Xclang "
        else
            clang_load_pass = "-fpass-plugin="
        end

        local clang_binary = symcc_llvm_clang()
        local clangpp_binary = symcc_llvm_clangxx()

        local runtime_32bit_dir = ""
        if target:dep("SymCCRuntime32_shared") then
            runtime_32bit_dir = path.absolute(target:dep("SymCCRuntime32_shared"):targetdir())
        end

        local variables = {
            SYMCC_RUNTIME_DIR = path.absolute(target:dep("SymCCRuntime_shared"):targetdir()),
            SYMCC_RUNTIME_32BIT_DIR = runtime_32bit_dir,
            CMAKE_CURRENT_BINARY_DIR = path.absolute(target:targetdir()),
            CLANG_BINARY = clang_binary,
            CLANGPP_BINARY = clangpp_binary,
            CLANG_LOAD_PASS = clang_load_pass
        }
        
        os.cp("compiler/symcc.in", path.join(target:targetdir(), "symcc"))
        os.cp("compiler/sym++.in", path.join(target:targetdir(), "sym++"))
        
        -- Progress reporting is best-effort: some xmake versions do not provide
        -- target:offset() and/or the utils.progress module.
        local progress = import("utils.progress", {try = true})
        if progress and progress.show then
            progress.show(0, "${color.build.target}generating symcc scripts")
        else
            cprint("${color.build.target}generating symcc scripts")
        end
        
        local content = io.readfile(path.join(target:targetdir(), "symcc"))
        for k, v in pairs(variables) do
            content = content:gsub("@" .. k .. "@", v)
        end
        io.writefile(path.join(target:targetdir(), "symcc"), content)
        local symcc_path = path.join(target:targetdir(), "symcc")
        if os.chmod then
            os.chmod(symcc_path, 0755)
        else
            os.vrunv("chmod", {"755", symcc_path})
        end

        local content_pp = io.readfile(path.join(target:targetdir(), "sym++"))
        for k, v in pairs(variables) do
            content_pp = content_pp:gsub("@" .. k .. "@", v)
        end
        io.writefile(path.join(target:targetdir(), "sym++"), content_pp)
        local sympp_path = path.join(target:targetdir(), "sym++")
        if os.chmod then
            os.chmod(sympp_path, 0755)
        else
            os.vrunv("chmod", {"755", sympp_path})
        end
    end)

-- Test runner (lit + FileCheck), similar to CMake's `ninja check`.
-- Usage: `xmake run check`
target("check")
    set_kind("phony")
    set_default(false)
    add_deps("SymCC", "SymCCRuntime_shared")
    if has_config("target_32bit") then
        add_deps("SymCCRuntime32_shared")
    end

    on_run(function (_)
        import("core.project.project")
        import("lib.detect.find_tool")

        local symcc_target = project.target("SymCC")
        assert(symcc_target, "SymCC target not found")

        local projectdir = os.projectdir()
        local test_source_root = path.join(projectdir, "test")
        local test_exec_root = path.absolute(path.join(symcc_target:targetdir(), "test"))
        os.mkdir(test_exec_root)

        -- Compute FileCheck prefixes based on selected backend.
        local backend = get_config("backend") or "qsym"
        local filecheck_args = nil
        if backend == "qsym" then
            filecheck_args = "--check-prefix=QSYM --check-prefix=ANY"
        elseif backend == "simple" then
            filecheck_args = "--check-prefix=SIMPLE --check-prefix=ANY"
        else
            raise("Unknown backend to test: %s", backend)
        end

        -- Determine LLVM major version for FileCheck prefix behavior (LLVM >= 14).
        local llvm_major = symcc_llvm_major()
        if llvm_major >= 14 then
            filecheck_args = filecheck_args .. " --allow-unused-prefixes"
        end

        -- Generate lit.site.cfg from template.
        local template_path = path.join(test_source_root, "lit.site.cfg.in")
        local site_cfg_path = path.join(test_exec_root, "lit.site.cfg")
        local content = io.readfile(template_path)
        content = content:gsub("@CMAKE_CURRENT_SOURCE_DIR@", test_source_root)
        content = content:gsub("@CMAKE_CURRENT_BINARY_DIR@", test_exec_root)
        content = content:gsub("@SYM_TEST_FILECHECK_ARGS@", filecheck_args)
        content = content:gsub("@TARGET_32BIT@", has_config("target_32bit") and "ON" or "OFF")
        io.writefile(site_cfg_path, content)

        -- Help lit find LLVM tools (FileCheck) reliably.
        local lit_args = {"--verbose"}

        -- Some distros only ship version-suffixed LLVM tools (e.g., llc-14).
        -- Create small shims in the build dir so tests can call `llc`, `opt`, `FileCheck`.
        local tools_dir = path.join(test_exec_root, "tools")
        os.mkdir(tools_dir)
        local function _chmod_755(p)
            if os.chmod then
                os.chmod(p, 0755)
            else
                os.vrunv("chmod", {"755", p})
            end
        end
        local function _write_shim(name, explicit_program, toolnames)
            local program = nil
            if explicit_program and os.isfile(explicit_program) then
                program = explicit_program
            end
            if not program then
                local found = nil
                for _, tname in ipairs(toolnames) do
                    found = find_tool(tname)
                    if found then
                        break
                    end
                end
                if found and found.program then
                    program = found.program
                end
            end
            if not program then
                return
            end
            local shim_path = path.join(tools_dir, name)
            local script = "#!/bin/sh\nexec \"" .. program .. "\" \"$@\"\n"
            io.writefile(shim_path, script)
            _chmod_755(shim_path)
        end
        _write_shim("llc", path.join(symcc_llvm_bindir(), "llc"), {"llc-" .. tostring(llvm_major), "llc"})
        _write_shim("opt", path.join(symcc_llvm_bindir(), "opt"), {"opt-" .. tostring(llvm_major), "opt"})
        _write_shim("FileCheck", path.join(symcc_llvm_bindir(), "FileCheck"), {"FileCheck-" .. tostring(llvm_major), "FileCheck"})

        -- Ensure our shims take precedence.
        table.insert(lit_args, "--path=" .. tools_dir)
        do
            local llvm_bindir = symcc_llvm_bindir()
            if llvm_bindir then
                table.insert(lit_args, "--path=" .. llvm_bindir)
            end
        end
        table.insert(lit_args, test_exec_root)

        cprint("${color.build.target}running lit test suite (%s backend)", backend)

        -- VS Code's xmake extension may run with a reduced environment and a
        -- PATH that does not include ~/.local/bin, even though an interactive
        -- terminal does. Be tolerant and try common locations.
        local function _find_lit_program()
            -- Use lit shipped with the selected LLVM installation first so the
            -- test runner and compiler tools always come from the same version.
            local llvm_lit = path.join(symcc_llvm_bindir(), "lit")
            if os.isexec(llvm_lit) then
                return llvm_lit, {}
            end

            local lit = find_tool("lit")
            if lit and lit.program then
                return lit.program, {}
            end

            local home = os.getenv("HOME")
            if home then
                local cand = path.join(home, ".local", "bin", "lit")
                if os.isfile(cand) then
                    return cand, {}
                end
            end

            -- Fallback: run lit as a python module if available.
            local py = find_tool("python3") or find_tool("python")
            if py and py.program then
                -- Prefer `lit.main` which exists with LLVM's lit package.
                return py.program, {"-m", "lit.main"}
            end

            return nil, nil
        end

        local lit_program, lit_prefix_args = _find_lit_program()
        assert(lit_program, "`lit` not found. Install with: python3 -m pip install lit (and ensure ~/.local/bin is on PATH)")
        local argv = {}
        if lit_prefix_args then
            for _, a in ipairs(lit_prefix_args) do
                table.insert(argv, a)
            end
        end
        for _, a in ipairs(lit_args) do
            table.insert(argv, a)
        end
        os.vrunv(lit_program, argv)
    end)
