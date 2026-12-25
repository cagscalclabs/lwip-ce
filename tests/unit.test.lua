local lwip = require("lwip")

local UNITS = {
  {name = "asm_ref", program = "XASMREF", checks = 4},
  {name = "parsers_json", program = "XJSON", checks = 6},
  {name = "parsers_url", program = "XURL", checks = 6},
  {name = "parsers_xml", program = "XXML", checks = 14},
  {name = "tls_aes", program = "XAES", checks = 21},
  {name = "tls_asn1", program = "XASN1", checks = 2},
  {name = "tls_base64", program = "XBASE64", checks = 10},
  {name = "tls_hash", program = "XHASH", checks = 13},
  {name = "tls_hkdf", program = "XHKDF", checks = 6},
  {name = "tls_hmac", program = "XHMAC", checks = 4},
  {name = "tls_hybrid", program = "XHYBRID", checks = 1},
  {name = "tls_key", program = "XKEY", checks = 11},
  {name = "tls_mlkem", program = "XMLKEM", checks = 1},
  {name = "tls_mlkem768", program = "XMLKEMH", checks = 1},
  {name = "tls_p256", program = "P256", checks = 11},
  {name = "tls_p256_retry", program = "P256RT", checks = 1},
  {name = "tls_p384", program = "P384", checks = 12},
  {name = "tls_pbkdf2", program = "XPBKDF2", checks = 5},
  {name = "tls_rsa_oaep", program = "XOAEP", checks = 2},
  {name = "tls_rsa_pss", program = "XPSS", checks = 2},
  {name = "tls_rsa_pss_sig", program = "XPSSSIG", checks = 2},
  {name = "tls_sha3", program = "XSHA3", checks = 1},
  {name = "tls_truststore", program = "XTRUST", checks = 2, files = {"common/lwIPCERT.8xv"}},
  {name = "tls_x25519", program = "X25519", checks = 7},
  {name = "tls_x509", program = "X509T", checks = 22},
}

local function passed(screen)
  local lower = screen:lower()
  if lower:find("fail") or lower:find("%f[%a]bad%f[%A]") then
    return false
  end
  return lower:find("success") or lower:find("pass") or lower:find("timing")
end

setup(function(calc)
  lwip.install(calc)
end)

for _, unit in ipairs(UNITS) do
  test(unit.name, function(calc)
    calc:send("unit/" .. unit.name .. "/bin/" .. unit.program .. ".8xp")
    for _, file in ipairs(unit.files or {}) do
      calc:send(file)
    end
    calc:launch(unit.program)
    local screens = {}
    for check = 1, unit.checks do
      local waiting, screen = lwip.wait_for_key(calc)
      if not waiting then
        error(("check %d never finished: %s"):format(check, screen))
      end
      print(("check %d: %s"):format(check, screen))
      if not passed(screen) then
        screens[#screens + 1] = ("check %d: %s"):format(check, screen)
      end
      calc:press("enter")
    end
    local _, final = lwip.wait_for_key(calc)
    expect(screens):to_equal({})
    expect(final):to_contain("Done")
  end)
end
