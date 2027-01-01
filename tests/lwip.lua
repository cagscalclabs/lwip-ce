local lwip = {}

local STOP_FRAMES = 900 * cebox.frames_per_second

local STATE = "common/lwip.cebox"

function lwip.install(calc)
  local saved = io.open(STATE)
  if saved then
    saved:close()
    calc:restore(cebox.open{state = STATE}:snapshot())
    return
  end
  calc:send("common/clibs.8xg")
  calc:send("common/lwip.8xv")
  calc:send("common/lwIPINST.8xp")
  local part = 0
  while true do
    local name = "common/LWIP." .. part .. ".8xv"
    local file = io.open(name)
    if not file then
      break
    end
    file:close()
    calc:send(name)
    part = part + 1
  end
  assert(part > 0, "no LWIP.*.8xv in tests/common")
  calc:launch("LWIPINST")
  local screen
  for _ = 1, 120 do
    calc:run{frames = cebox.frames_per_second // 2}
    screen = table.concat(calc:screen_text(), "\n")
    if screen:find("Successfully installed", 1, true) then
      calc:press("left", "enter")
      return
    end
  end
  error("lwIP installer did not finish: " .. screen)
end

function lwip.wait_for_key(calc)
  local stop = calc:run{stop_when = "halted", frames = STOP_FRAMES}
  calc:run{frames = 2}
  local lines = calc:screen_text()
  table.remove(lines, 1)
  return stop.reason == "condition", table.concat(lines, "\n")
end

return lwip
