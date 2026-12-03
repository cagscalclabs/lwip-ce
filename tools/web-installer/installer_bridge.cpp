// Browser installer bridge: a small C ABI over tilibs for docs/_static/installer.js.
//
// Built to WebAssembly by build.sh against the Emscripten build of tilibs
// (https://github.com/adriweb/tilibs, the same stack WebTILP uses). WebUSB
// access goes through libusb's Emscripten backend, so the page must have
// granted the calculator with navigator.usb.requestDevice() before lw_open().
//
// Every call that touches the cable can suspend (Asyncify); call those with
// ccall(..., {async: true}) one at a time. lw_progress_cnt/max only read memory
// and may be called while another call is suspended.
#include <emscripten.h>
#include <glib.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <ticables.h>
#include <ticalcs.h>
#include <tifiles.h>
#include <ticonv.h>

namespace {
CableHandle* cable = nullptr;
CalcHandle* calc = nullptr;
CalcModel model = CALC_NONE;
CalcUpdate update{};
std::string info_json;

void noop_update(void) {}

void close_all(void)
{
    if (calc) {
        ticalcs_cable_detach(calc);
        ticalcs_handle_del(calc);
        calc = nullptr;
    }
    if (cable) {
        ticables_cable_close(cable);
        ticables_handle_del(cable);
        cable = nullptr;
    }
    model = CALC_NONE;
}

bool retryable(int err)
{
    return err == 257 /* NOT_READY */ || err == 269 /* BUSY */ ||
           (err >= 3 && err <= 6) /* cable read/write error or timeout */;
}

int wait_ready(void)
{
    int err = ticalcs_calc_isready(calc);
    for (int tries = 0; err && retryable(err) && tries < 5; tries++) {
        emscripten_sleep(200);
        err = ticalcs_calc_isready(calc);
    }
    return err;
}

void json_string(std::string& out, const char* s)
{
    out += '"';
    for (; s && *s; s++) {
        if (*s == '"' || *s == '\\') out += '\\';
        if ((unsigned char)*s >= 0x20) out += *s;
    }
    out += '"';
}
} // namespace

extern "C" {

EMSCRIPTEN_KEEPALIVE
int lw_init(void)
{
    int err = ticables_library_init();
    if (!err) err = tifiles_library_init();
    if (!err) err = ticalcs_library_init();
    update.start = update.stop = update.refresh = update.pbar = update.label = noop_update;
    return err;
}

// Opens the first USB calculator the page has been granted and checks that it
// is a TI-84 Plus CE family model that answers.
EMSCRIPTEN_KEEPALIVE
int lw_open(void)
{
    close_all();
    cable = ticables_handle_new(CABLE_USB, PORT_1);
    if (!cable) return -1;
    ticables_options_set_timeout(cable, 50);
    ticables_options_set_delay(cable, 10);

    int err = ticables_cable_open(cable);
    if (!err) err = ticalcs_probe_usb_calc(cable, &model);
    ticables_cable_close(cable);
    if (err) {
        close_all();
        return err;
    }
    if (model != CALC_TI84PCE_USB && model != CALC_TI83PCE_USB) {
        close_all();
        return -2;
    }

    calc = ticalcs_handle_new(model);
    if (!calc) {
        close_all();
        return -1;
    }
    ticalcs_update_set(calc, &update);
    err = ticalcs_cable_attach(calc, cable);
    if (!err) err = wait_ready();
    if (err) close_all();
    return err;
}

// {"model":"...","os":"5.8.0.0022","ram_free":N,"flash_free":N}; null on error.
EMSCRIPTEN_KEEPALIVE
const char* lw_info_json(void)
{
    if (!calc) return nullptr;
    CalcInfos infos{};
    if (ticalcs_calc_get_version(calc, &infos)) return nullptr;
    info_json = "{\"model\":";
    json_string(info_json, ticalcs_model_to_string(model));
    info_json += ",\"os\":";
    json_string(info_json, (infos.mask & INFOS_OS_VERSION) ? infos.os_version : "");
    info_json += ",\"ram_free\":";
    info_json += (infos.mask & INFOS_RAM_FREE) ? std::to_string(infos.ram_free) : "null";
    info_json += ",\"flash_free\":";
    info_json += (infos.mask & INFOS_FLASH_FREE) ? std::to_string(infos.flash_free) : "null";
    info_json += '}';
    return info_json.c_str();
}

// Sends one variable file from the module's filesystem. archive: 1 stores it
// in Archive, 0 in RAM, -1 keeps the flag recorded in the file.
EMSCRIPTEN_KEEPALIVE
int lw_send(const char* path, int archive)
{
    if (!calc) return -1;
    if (!tifiles_file_is_ti(path)) return -3;
    FileContent* content = tifiles_content_create_regular(model);
    if (!content) return -1;
    int err = tifiles_file_read_regular(path, content);
    if (!err) {
        for (unsigned i = 0; i < content->num_entries; i++) {
            if (archive >= 0) content->entries[i]->attr = archive ? ATTRB_ARCHIVED : ATTRB_NONE;
        }
        update.cnt1 = 0;
        update.max1 = 0;
        err = wait_ready();
        if (!err) err = ticalcs_calc_send_var(calc, MODE_NORMAL, content);
    }
    tifiles_content_delete_regular(content);
    return err;
}

// Runs a program the way the home screen would. type is the variable type
// (0x05 program, 0x06 protected/assembly program).
EMSCRIPTEN_KEEPALIVE
int lw_execute(const char* name, int type)
{
    if (!calc) return -1;
    VarEntry ve{};
    std::strncpy(ve.name, name, sizeof(ve.name) - 1);
    ve.type = (uint8_t)type;
    int err = wait_ready();
    if (!err) err = ticalcs_calc_execute(calc, &ve, "");
    return err;
}

EMSCRIPTEN_KEEPALIVE
int lw_progress_cnt(void) { return update.cnt1; }

EMSCRIPTEN_KEEPALIVE
int lw_progress_max(void) { return update.max1; }

EMSCRIPTEN_KEEPALIVE
const char* lw_error(int err)
{
    static char* text = nullptr;
    if (text) {
        g_free(text);
        text = nullptr;
    }
    if (err == -2) return "The connected device is not a TI-84 Plus CE.";
    if (err == -3) return "The file is not a TI variable.";
    if (!ticalcs_error_get(err, &text) || !ticables_error_get(err, &text) || !tifiles_error_get(err, &text)) {
        return text;
    }
    return nullptr;
}

EMSCRIPTEN_KEEPALIVE
void lw_close(void)
{
    close_all();
}

} // extern "C"

int main() { return 0; }
