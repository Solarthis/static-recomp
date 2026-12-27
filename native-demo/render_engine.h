/* Shared headless Metal + independent CPU reference render engine for ARM64 Render Test.
 * Used identically by CLI --self-test and the native AppKit window.
 */
#pragma once

#import <Foundation/Foundation.h>
#include <stdint.h>

#define DEMO_TEX_W 128u
#define DEMO_TEX_H 128u
#define DEMO_PASS_COUNT 6

typedef struct DemoPassResult {
    const char *name;
    const char *description;
    uint32_t byte_diff_px;
    uint32_t over_tol_px;
    int max_err;
    char max_channel;
    int max_allow;
    int passed;
    uint8_t *gpu_rgba; /* DEMO_TEX_W * DEMO_TEX_H * 4 */
    uint8_t *ref_rgba; /* DEMO_TEX_W * DEMO_TEX_H * 4 */
} DemoPassResult;

typedef struct DemoSuiteResult {
    char device_name[128];
    char bindings_summary[256];
    int self_tests_passed;
    int self_tests_total;
    int invalid_msl_rejected;
    int distinct_pairs;
    int total_pairs;
    int all_passed;
    DemoPassResult passes[DEMO_PASS_COUNT];
    char error_msg[256];
} DemoSuiteResult;

/* Run the full 6-pass offscreen Metal verification using resources inside res_dir
 * (fixture_scene.dll, shaders_manifest.json, *.metal). Returns 0 on full pass. */
int demo_run_suite(NSString *res_dir, DemoSuiteResult *out);
void demo_free_suite(DemoSuiteResult *r);
