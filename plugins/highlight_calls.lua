-- plugins/highlight_calls.lua
-- Flags unnamed functions (`sub_*`) with high outgoing call fan-out as wrapper/dispatcher candidates.

chimera.on_analysis_complete(function(project)
    local flagged = 0
    for _, func in ipairs(project:functions()) do
        if func:name():match("^sub_") and func:call_count() > 15 then
            func:set_comment("High-complexity wrapper candidate")
            func:set_color("#e06c75")
            flagged += 1
        end
    end

    if flagged > 0 then
        chimera.log("[highlight_calls] Flagged " .. tostring(flagged) .. " high-complexity wrapper candidate(s)")
    end
end)
