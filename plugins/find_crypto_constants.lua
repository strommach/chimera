-- plugins/find_crypto_constants.lua
-- Scans readable binary segments for well-known cryptographic tables and constants,
-- bookmarking hits and annotating any referencing functions.

local SIGNATURES = {
    {
        name = "AES Forward S-Box",
        bytes = "\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5\x30\x01\x67\x2b\xfe\xd7\xab\x76",
    },
    {
        name = "AES Inverse S-Box",
        bytes = "\x52\x09\x6a\xd5\x30\x36\xa5\x38\xbf\x40\xa3\x9e\x81\xf3\xd7\xfb",
    },
    {
        name = "SHA-256 Round Constants (LE)",
        bytes = "\x98\x2f\x8a\x42\x91\x44\x37\x71\xcf\xfb\xc0\xb5",
    },
    {
        name = "SHA-256 Round Constants (BE)",
        bytes = "\x42\x8a\x2f\x98\x71\x37\x44\x91\xb5\xc0\xfb\xcf",
    },
    {
        name = "ChaCha20/Salsa20 Sigma Constant",
        bytes = "expand 32-byte k",
    },
    {
        name = "ChaCha20/Salsa20 Tau Constant",
        bytes = "expand 16-byte k",
    },
    {
        name = "MD5/SHA-1 Initial State (LE)",
        bytes = "\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10",
    },
}

chimera.on_analysis_complete(function(project)
    local total_hits = 0

    for _, sig in ipairs(SIGNATURES) do
        local hits = project:find_bytes(sig.bytes)
        for _, addr in ipairs(hits) do
            total_hits += 1
            project:set_bookmark(addr, sig.name)
            project:set_comment(addr, "Detected crypto constant: " .. sig.name)
            chimera.log("[find_crypto_constants] " .. sig.name .. " at " .. chimera.hex(addr))

            for _, xref in ipairs(project:xrefs_to(addr)) do
                local func_addr = xref:from_func()
                if func_addr ~= nil then
                    local func = project:function_at(func_addr)
                    if func ~= nil then
                        func:set_comment("References " .. sig.name .. " (" .. chimera.hex(addr) .. ")")
                        func:set_color("#d19a66")
                    end
                end
            end
        end
    end

    if total_hits == 0 then
        chimera.log("[find_crypto_constants] No known cryptographic constants detected")
    end
end)
