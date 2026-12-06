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
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <ticables.h>
#include <ticalcs.h>
#include <tifiles.h>
#include <ticonv.h>
#include "keys83p.h"

namespace {
CableHandle* cable = nullptr;
CalcHandle* calc = nullptr;
CalcModel model = CALC_NONE;
CalcUpdate update{};
std::string info_json;
std::string app_info_json;
uint32_t installed_app_type = TI83p_APPL;
std::string installed_app_name = "LWIP";

// Offset of the version string inside the linked image (__lwip_version_off in
// tools/build/meta/linker_script_lwip.ld).
constexpr size_t LWIP_VERSION_OFFSET = 0x1000;
// Where the linked image starts: see lw_installed_app_info_json().
constexpr size_t LWIP_IMAGE_PTR = 0x112;
constexpr size_t LWIP_IMAGE_BIAS = 0x100;
constexpr size_t LWIP_VERSION_MAX = 32;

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

VarEntry* find_lwip_app(GNode* node)
{
    for (GNode* current = node; current; current = current->next) {
        auto* entry = static_cast<VarEntry*>(current->data);
        if (entry && entry->type == TI83p_APPL && g_ascii_strcasecmp(entry->name, "LWIP") == 0) {
            return entry;
        }
        if (VarEntry* found = find_lwip_app(current->children)) return found;
    }
    return nullptr;
}

bool valid_version(const char* version)
{
    if (!version || !*version) return false;
    unsigned components = 0;
    bool digit = false;
    for (const char* p = version; *p; ++p) {
        if (*p >= '0' && *p <= '9') {
            digit = true;
        } else if (*p == '.' && digit && components < 2) {
            ++components;
            digit = false;
        } else {
            return false;
        }
    }
    return components == 2 && digit;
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

// Finds the installed lwIP Flash Application and reads the version string
// embedded by the linker at offset 0x1000 of the linked image. A null version
// means the app is an older build that predates the fixed version-string slot.
EMSCRIPTEN_KEEPALIVE
const char* lw_installed_app_info_json(void)
{
    GNode* vars = nullptr;
    GNode* apps = nullptr;
    int err = wait_ready();
    if (!err) err = ticalcs_calc_get_dirlist(calc, &vars, &apps);
    if (err) {
        ticalcs_dirlist_destroy(&vars);
        ticalcs_dirlist_destroy(&apps);
        app_info_json = "{\"error\":" + std::to_string(err) + "}";
        return app_info_json.c_str();
    }

    VarEntry* entry = find_lwip_app(vars);
    if (!entry) entry = find_lwip_app(apps);
    if (!entry) {
        ticalcs_dirlist_destroy(&vars);
        ticalcs_dirlist_destroy(&apps);
        app_info_json = "{\"installed\":false,\"version\":null}";
        return app_info_json.c_str();
    }

    VarRequest request{};
    std::strncpy(request.name, entry->name, sizeof(request.name) - 1);
    request.type = entry->type;
    installed_app_type = entry->type;
    installed_app_name = entry->name;
    ticalcs_dirlist_destroy(&vars);
    ticalcs_dirlist_destroy(&apps);

    FlashContent* content = tifiles_content_create_flash(model);
    if (!content) {
        app_info_json = "{\"error\":-1}";
        return app_info_json.c_str();
    }
    err = wait_ready();
    if (!err) err = ticalcs_calc_recv_app(calc, content, &request);
    if (err) {
        tifiles_content_delete_flash(content);
        app_info_json = "{\"error\":" + std::to_string(err) + "}";
        return app_info_json.c_str();
    }

    // The app starts with its CE application container (header, eZ8 block,
    // relocation table), so the linked image does not begin at offset 0.
    // Locate it the way ce-libify's bootstrap does:
    //   image = app_start + 0x100 + u24(app_start + 0x112)
    const char* version = nullptr;
    const uint8_t* app = content->data_part;
    const size_t length = content->data_length;
    if (app && length > LWIP_IMAGE_PTR + 3) {
        const size_t image = LWIP_IMAGE_BIAS + (app[LWIP_IMAGE_PTR] | (app[LWIP_IMAGE_PTR + 1] << 8) |
                                                ((size_t)app[LWIP_IMAGE_PTR + 2] << 16));
        const size_t offset = image + LWIP_VERSION_OFFSET;
        if (offset < length) {
            const size_t limit = std::min(length - offset, LWIP_VERSION_MAX);
            const char* candidate = reinterpret_cast<const char*>(app + offset);
            if (std::memchr(candidate, '\0', limit) && valid_version(candidate)) version = candidate;
        }
    }

    app_info_json = "{\"installed\":true,\"version\":";
    if (version) json_string(app_info_json, version);
    else app_info_json += "null";
    app_info_json += '}';
    tifiles_content_delete_flash(content);
    return app_info_json.c_str();
}

// Whether an lwIP Flash Application is on the calculator, from the directory
// listing only (no app transfer): 1 yes, 0 no, or minus the link error. Lets
// the page retry a delete whose reply was lost without deleting twice.
EMSCRIPTEN_KEEPALIVE
int lw_installed_app_present(void)
{
    if (!calc) return -1;
    GNode* vars = nullptr;
    GNode* apps = nullptr;
    int err = wait_ready();
    if (!err) err = ticalcs_calc_get_dirlist(calc, &vars, &apps);
    const bool found = !err && (find_lwip_app(vars) || find_lwip_app(apps));
    ticalcs_dirlist_destroy(&vars);
    ticalcs_dirlist_destroy(&apps);
    return err ? -err : (found ? 1 : 0);
}

// Remove the old Flash Application before compacting flash storage.
EMSCRIPTEN_KEEPALIVE
int lw_delete_installed_app(void)
{
    VarRequest request{};
    std::strncpy(request.name, installed_app_name.c_str(), sizeof(request.name) - 1);
    request.type = installed_app_type;
    int err = wait_ready();
    if (!err) err = ticalcs_calc_del_var(calc, &request);
    return err;
}

// One readiness check, with no waiting of its own: 0 when the calculator
// answers, else the link error. The page retries it as its own step between
// every action.
EMSCRIPTEN_KEEPALIVE
int lw_ready(void)
{
    if (!calc) return -1;
    return ticalcs_calc_isready(calc);
}

// Starts GarbageCollect from the home screen. The token key only pastes the
// command, so press Enter to run it and 2 to answer Yes at the "Garbage
// Collect?" prompt. Returns once the 2 is sent, without waiting: the
// calculator drops off the link while it collects, and the page's next
// readiness step (lw_ready, reopening the link between tries) waits it out.
// Returns 0 when collection was started, the link error if it failed before
// the 2 was sent (nothing started; safe to repeat), or minus the link error if
// sending the 2 failed (collection may have started; do not press the keys
// again, wait for the calculator instead).
EMSCRIPTEN_KEEPALIVE
int lw_garbage_collect(void)
{
    static const uint16_t keys[] = { KEY83P_Clear, KEY83P_GarbageC, KEY83P_Enter };
    if (!calc) return -1;
    int err = wait_ready();
    for (size_t i = 0; !err && i < sizeof(keys) / sizeof(keys[0]); i++)
        err = ticalcs_calc_send_key(calc, keys[i]);
    if (err) return err;
    emscripten_sleep(1000);          // let the prompt appear
    err = ticalcs_calc_send_key(calc, KEY83P_2);
    return err ? -err : 0;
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
