// Original test program for frame-runtime: a small 2D engine. Everything lives on the heap and is updated and drawn through virtual methods.
#include "fixture.h"
#define INTERNAL __attribute__((noinline)) static
using size_type = decltype(sizeof 0);
extern "C" {
void *malloc(size_type); void *calloc(size_type, size_type); void *realloc(void *, size_type); void free(void *);
void *memcpy(void *, const void *, size_type); void *memset(void *, int, size_type);
double sin(double); double cos(double); double sqrt(double);
}
void *operator new(size_type n) { return malloc(n); }
void operator delete(void *p) noexcept { free(p); }
void operator delete(void *p, size_type) noexcept { free(p); }

struct Engine;
struct Painter {                                             // the frame's draw data, reused by every frame
    Vertex *v; uint16_t *i; uint32_t nv, ni;
    void quad(const float (*corner)[2], float z, const float *color);
};
struct Entity {
    uint32_t id, age;
    float x, y, vx, vy, size, angle, z, color[4];
    Entity(uint32_t n, float px, float py, float s) : id(n), age(0), x(px), y(py), vx(0), vy(0), size(s), angle(0), z(0), color{1, 1, 1, 1} {}
    virtual ~Entity() {}
    virtual bool update(Engine &, float dt) { x += vx * dt; y += vy * dt; return true; }    // false: remove me
    virtual void draw(Painter &p) const { square(p, x, y, size, angle); }
    virtual bool glows() const { return false; }
    virtual void hit(Engine &, Entity &other) { (void)other; }
    void square(Painter &p, float cx, float cy, float half, float turn) const;
};
typedef double (*Curve)(double);
typedef int32_t (*Before)(const Entity *, const Entity *);
struct Engine {
    Entity **list; uint32_t count, room;
    double *now, *old;                                       // a 16x16 wave field
    Painter paint; Header head; uint8_t *texels;
    Curve curve; Before before;
    uint32_t frame, next_id, hits, spawned, buttons, curve_index, seed, drawn;
    double time;
    Input in;
    Engine *next;
    uint32_t random() { seed = seed * 1664525u + 1013904223u; return seed >> 8; }
    float unit() { return (float)(random() & 0xFFFF) * (1.0f / 65536.0f); }
    void add(Entity *e);
};
static Engine *g_engines;

INTERNAL double curve_sine(double t) { return 0.75 + 0.25 * sin(t); }
INTERNAL double curve_cosine(double t) { return 0.7 + 0.3 * cos(t * 1.5); }
INTERNAL double curve_root(double t) { double f = t - (double)(int64_t)t; return 0.5 + 0.5 * sqrt(f); }
static Curve const k_curves[3] = {curve_sine, curve_cosine, curve_root};
INTERNAL int32_t far_first(const Entity *a, const Entity *b) { return a->z > b->z ? -1 : a->z < b->z ? 1 : a->id < b->id ? -1 : 1; }
INTERNAL int32_t old_first(const Entity *a, const Entity *b) { return a->id < b->id ? -1 : 1; }

static inline float snap(float v) {                          // to 1/16 pixel, kept near the view
    if (!(v > -64.0f)) v = -64.0f;
    if (v > 320.0f) v = 320.0f;
    return (float)(int32_t)(v * 16.0f + (v < 0 ? -0.5f : 0.5f)) * 0.0625f;
}
void Painter::quad(const float (*c)[2], float z, const float *color) {
    static const float k_uv[4][2] = {{-1, -1}, {1, -1}, {1, 1}, {-1, 1}};
    static const uint16_t k_index[6] = {0, 1, 2, 0, 2, 3};
    if (nv + 4 > MAX_VERTICES) return;
    for (uint32_t k = 0; k < 6; k++) i[ni++] = (uint16_t)(nv + k_index[k]);
    for (uint32_t k = 0; k < 4; k++) {
        Vertex &o = v[nv++];
        o.x = snap(c[k][0]) * (2.0f / VIEW) - 1.0f; o.y = 1.0f - snap(c[k][1]) * (2.0f / VIEW); o.z = z; o.w = 1.0f;
        o.u = k_uv[k][0]; o.v = k_uv[k][1];
        o.r = color[0]; o.g = color[1]; o.b = color[2]; o.a = color[3];
    }
}
void Entity::square(Painter &p, float cx, float cy, float half, float turn) const {
    float s = (float)sin(turn) * half, c = (float)cos(turn) * half;
    float corner[4][2] = {{cx - c + s, cy - s - c}, {cx + c + s, cy + s - c}, {cx + c - s, cy + s + c}, {cx - c - s, cy - s + c}};
    p.quad(corner, z, color);
}
void Engine::add(Entity *e) {
    if (count == room) { room = room ? room * 2 : 4; list = (Entity **)realloc(list, room * sizeof *list); }
    list[count++] = e;
}

struct Particle : Entity {
    float life;
    Particle(uint32_t n, float px, float py, float s, float l) : Entity(n, px, py, s), life(l) {}
    bool update(Engine &e, float dt) override {
        Entity::update(e, dt);
        vy += 60.0f * dt; angle += dt * 3; size *= 0.985f; life -= dt;
        color[3] = life > 1 ? 0.75f : life * 0.75f;
        return life > 0;
    }
    bool glows() const override { return true; }
};
static void burst(Engine &e, const Entity &from, uint32_t n) {
    for (uint32_t k = 0; k < n && e.count < 120; k++) {
        float life = 0.3f + e.unit();
        Particle *p = new Particle(e.next_id++, from.x, from.y, 4.0f + 8.0f * e.unit(), life);
        p->vx = (e.unit() - 0.5f) * 120; p->vy = (e.unit() - 0.75f) * 120;
        p->z = (float)(2 * (p->id % 500) + 2) * (1.0f / 1024);                // even steps; solid objects use odd ones
        p->color[0] = 0.5f + 0.5f * e.unit(); p->color[1] = e.unit(); p->color[2] = from.color[2];
        e.add(p); e.spawned++;
    }
}
struct Bouncer : Entity {
    using Entity::Entity;
    bool update(Engine &e, float dt) override {
        Entity::update(e, dt);
        if (x < size) { x = size; vx = -vx; } else if (x > VIEW - size) { x = VIEW - size; vx = -vx; }
        if (y < size) { y = size; vy = -vy; } else if (y > VIEW - size) { y = VIEW - size; vy = -vy; }
        angle += vx * dt * 0.05f;
        return true;
    }
    void hit(Engine &e, Entity &o) override {
        float t = vx; vx = o.vx; o.vx = t; t = vy; vy = o.vy; o.vy = t;
        color[1] = 1.0f - color[1];
        if (e.hits % 4 == 0) burst(e, *this, 2);
    }
};
struct Orbiter : Entity {
    double phase, rate, radius;
    Orbiter(uint32_t n, float s, double r) : Entity(n, VIEW / 2, VIEW / 2, s), phase(n), rate(0.4 + 0.1 * n), radius(r) {}
    bool update(Engine &e, float dt) override {
        phase += rate * dt;
        x = (float)(VIEW / 2 + radius * cos(phase)); y = (float)(VIEW / 2 + radius * sin(phase) * e.curve(e.time));
        angle = (float)(phase * 2);
        return true;
    }
};
struct Chain : Entity {                                      // owns a list of links that follow each other
    struct Link { float x, y; Link *next; } *first;
    Chain(uint32_t n, float s, uint32_t links) : Entity(n, 40, 40, s), first(nullptr) {
        for (uint32_t k = 0; k < links; k++) { Link *l = new Link; l->x = x; l->y = y; l->next = first; first = l; }
    }
    ~Chain() override { while (first) { Link *l = first; first = l->next; delete l; } }
    bool update(Engine &e, float dt) override {
        x = (float)(VIEW / 2 + 100 * sin(e.time * 0.9)); y = (float)(VIEW / 2 + 90 * sin(e.time * 1.3 + 1));
        float tx = x, ty = y, follow = 9 * dt;
        for (Link *l = first; l; l = l->next) { l->x += (tx - l->x) * follow; l->y += (ty - l->y) * follow; tx = l->x; ty = l->y; }
        return true;
    }
    void draw(Painter &p) const override {
        float s = size;
        for (const Link *l = first; l; l = l->next) { square(p, l->x, l->y, s, s * 0.3f); s *= 0.8f; }
    }
};
struct Player : Bouncer {
    using Bouncer::Bouncer;
    bool update(Engine &e, float dt) override {
        float power = e.in.buttons & 2 ? 500.0f : 250.0f;
        vx = (vx + e.in.move_x * power * dt) * 0.98f; vy = (vy + e.in.move_y * power * dt) * 0.98f;
        if (e.in.buttons & 1) burst(e, *this, 1 + (e.in.wheel & 3));
        return Bouncer::update(e, dt);
    }
    void hit(Engine &e, Entity &o) override { size = size > 14 ? 9 : size + 0.5f; Bouncer::hit(e, o); }
};

INTERNAL void step_field(Engine &e, float dt) {
    const Entity &p = *e.list[0];
    uint32_t cx = (uint32_t)(p.x * (1.0f / 16)) & 15, cy = (uint32_t)(p.y * (1.0f / 16)) & 15;
    e.now[cy * FIELD + cx] += 4.0 * dt;
    for (uint32_t y = 0; y < FIELD; y++)
        for (uint32_t x = 0; x < FIELD; x++) {
            double c = e.now[y * FIELD + x], s = e.now[y * FIELD + ((x + 1) & 15)] + e.now[y * FIELD + ((x + 15) & 15)]
                + e.now[((y + 1) & 15) * FIELD + x] + e.now[((y + 15) & 15) * FIELD + x];
            e.old[y * FIELD + x] = (2 * c - e.old[y * FIELD + x] + 0.2 * (s - 4 * c)) * 0.995;
        }
    double *t = e.now; e.now = e.old; e.old = t;
}
INTERNAL Engine *find(uint64_t handle) {                      // a handle is compared, never followed
    for (Engine *e = g_engines; e; e = e->next) if ((uint64_t)(uintptr_t)e == handle) return e;
    return nullptr;
}
API uint64_t fr_create(uint32_t seed, uint32_t movers) {
    if (movers < 1 || movers > 40) return 0;
    Engine *e = new Engine;
    memset(e, 0, sizeof *e);
    e->seed = seed; e->curve = k_curves[0]; e->before = far_first;
    e->now = (double *)calloc(FIELD * FIELD, sizeof(double)); e->old = (double *)calloc(FIELD * FIELD, sizeof(double));
    e->paint.v = (Vertex *)malloc(MAX_VERTICES * sizeof(Vertex)); e->paint.i = (uint16_t *)malloc(MAX_INDICES * sizeof(uint16_t));
    e->texels = (uint8_t *)malloc(FIELD * FIELD * 4);
    for (uint32_t n = 0; n < movers + 1; n++) {
        Entity *o;
        float s = 5 + 9 * e->unit(), px = 20 + 216 * e->unit(), py = 20 + 216 * e->unit();
        if (n == 0) o = new Player(n, VIEW / 2, VIEW / 2, 10);
        else if (n % 4 == 3) o = new Orbiter(n, s, 30.0 + 3 * n);
        else if (n % 8 == 5) o = new Chain(n, s, 4);
        else o = new Bouncer(n, px, py, s);
        o->vx = (e->unit() - 0.5f) * 160; o->vy = (e->unit() - 0.5f) * 160;
        o->z = (float)(2 * ((n * 29) % 500) + 1) * (1.0f / 1024);
        for (uint32_t k = 0; k < 3; k++) o->color[k] = 0.25f + 0.75f * e->unit();
        e->add(o);
    }
    e->next_id = movers + 1; e->drawn = 1; e->next = g_engines;
    g_engines = e;
    return (uint64_t)(uintptr_t)e;
}
API int32_t fr_update(uint64_t handle, const Input *in, float dt) {
    Engine *e = find(handle);
    if (!e) return FR_BAD_HANDLE;
    if (!in || !(dt > 0) || dt > 0.1f || !(in->move_x >= -1 && in->move_x <= 1 && in->move_y >= -1 && in->move_y <= 1)) return FR_BAD_VALUE;
    if (!e->drawn) return FR_BAD_ORDER;
    memcpy(&e->in, in, sizeof *in);
    if (in->buttons & ~e->buttons & 4) { e->curve_index = (e->curve_index + 1) % 3; e->curve = k_curves[e->curve_index]; e->before = e->curve_index == 1 ? old_first : far_first; }
    e->buttons = in->buttons; e->time += dt; e->frame++; e->drawn = 0;
    uint32_t n = e->count, kept = 0;
    for (uint32_t k = 0; k < n; k++) {                        // new objects are added behind n and start with the next frame
        Entity *o = e->list[k];
        o->age++;
        if (!o->update(*e, dt)) { delete o; e->list[k] = nullptr; }
    }
    for (uint32_t k = 0; k < e->count; k++) if (Entity *o = e->list[k]) e->list[kept++] = o;
    e->count = n = kept;
    for (uint32_t a = 0; a < n; a++) {
        Entity *p = e->list[a];
        if (p->glows()) continue;
        for (uint32_t b = a + 1; b < n; b++) {
            Entity *q = e->list[b];
            float dx = p->x - q->x, dy = p->y - q->y, r = p->size + q->size;
            if (dx * dx + dy * dy >= r * r || q->glows()) continue;
            if (dx * (p->vx - q->vx) + dy * (p->vy - q->vy) < 0) { e->hits++; p->hit(*e, *q); }
        }
    }
    step_field(*e, dt);
    return FR_OK;
}
API int32_t fr_draw(uint64_t handle) {
    static const float k_back[4][2] = {{0, 0}, {VIEW, 0}, {VIEW, VIEW}, {0, VIEW}}, k_white[4] = {1, 1, 1, 1};
    Engine *e = find(handle);
    if (!e) return FR_BAD_HANDLE;
    if (e->drawn) return FR_BAD_ORDER;
    Painter &p = e->paint;
    p.nv = p.ni = 0;
    p.quad(k_back, 1023.0f / 1024, k_white);
    Entity **glow = (Entity **)malloc(e->count * sizeof *glow);
    uint32_t n = 0;
    for (uint32_t k = 0; k < e->count; k++) {
        Entity *o = e->list[k];
        if (!o->glows()) { o->draw(p); continue; }
        uint32_t at = n++;
        while (at && e->before(o, glow[at - 1]) < 0) { glow[at] = glow[at - 1]; at--; }
        glow[at] = o;
    }
    Header &h = e->head;
    h.solid_indices = p.ni - 6;
    for (uint32_t k = 0; k < n; k++) glow[k]->draw(p);
    free(glow);
    h.frame = e->frame; h.vertices = p.nv; h.glow_indices = p.ni - 6 - h.solid_indices;
    for (uint32_t k = 0; k < 3; k++) h.tint[k] = (float)e->curve(e->time + k);
    h.tint[3] = 1;
    h.entities = e->count; h.hits = e->hits; h.spawned = e->spawned; h.curve = e->curve_index;
    for (uint32_t k = 0; k < FIELD * FIELD; k++) {
        double f = e->now[k] * 400 + 40 + (double)((k + e->frame) & 15);
        uint8_t b = f < 0 ? 0 : f > 255 ? 255 : (uint8_t)(int32_t)f;
        e->texels[4 * k] = (uint8_t)(b >> 2); e->texels[4 * k + 1] = (uint8_t)(b >> 1); e->texels[4 * k + 2] = b; e->texels[4 * k + 3] = 255;
    }
    e->drawn = 1;
    return FR_OK;
}
API int32_t fr_read(uint64_t handle, uint32_t what, uint32_t offset, void *to, uint32_t size) {
    const Engine *e = find(handle);
    if (!e) return FR_BAD_HANDLE;
    if (!e->drawn || !e->frame) return FR_BAD_ORDER;
    const void *from; uint32_t have;
    switch (what) {
    case READ_HEADER: from = &e->head; have = sizeof e->head; break;
    case READ_VERTICES: from = e->paint.v; have = e->paint.nv * (uint32_t)sizeof(Vertex); break;
    case READ_INDICES: from = e->paint.i; have = e->paint.ni * 2; break;
    case READ_FIELD: from = e->texels; have = FIELD * FIELD * 4; break;
    default: return FR_BAD_VALUE;
    }
    if (!to || offset > have || size > have - offset) return FR_BAD_RANGE;
    memcpy(to, (const uint8_t *)from + offset, size);
    return FR_OK;
}
INTERNAL uint64_t mix(uint64_t h, const void *data, uint32_t n) {
    const uint8_t *p = (const uint8_t *)data;
    for (uint32_t k = 0; k < n; k++) h = (h ^ p[k]) * 0x100000001B3ull;
    return h;
}
API uint64_t fr_state(uint64_t handle) {
    const Engine *e = find(handle);
    uint64_t h = 0xCBF29CE484222325ull;
    if (!e) return 0;
    for (uint32_t k = 0; k < e->count; k++) { const Entity *o = e->list[k]; h = mix(h, &o->id, 13 * 4); }     // id .. color
    h = mix(h, e->now, FIELD * FIELD * 8); h = mix(h, e->old, FIELD * FIELD * 8);
    return mix(mix(h, &e->frame, 8 * 4), &e->time, 8);
}
API int32_t fr_destroy(uint64_t handle) {
    Engine *e = find(handle);
    if (!e) return FR_BAD_HANDLE;
    for (Engine **p = &g_engines; *p; p = &(*p)->next) if (*p == e) { *p = e->next; break; }
    for (uint32_t k = 0; k < e->count; k++) delete e->list[k];
    free(e->list); free(e->now); free(e->old); free(e->paint.v); free(e->paint.i); free(e->texels);
    delete e;
    return FR_OK;
}
API int32_t fr_break(uint64_t handle, uint32_t kind, uint64_t value) {
    Engine *e = find(handle);
    if (!e) return FR_BAD_HANDLE;
    if (kind == 0) memcpy(&e->curve, &value, 8);              // a damaged function pointer
    else if (kind == 1) memcpy((void *)e->list[1], &value, 8);   // a damaged method table pointer
    else if (kind == 2) delete e->list[1];                    // still in the list: used after free
    else if (kind == 3) e->paint.v = (Vertex *)realloc(e->paint.v, 100);     // too small for the frame
    else return FR_BAD_VALUE;
    return FR_OK;
}
API uint64_t start(void) {
    uint64_t e = fr_create(7, 12), h = 1;
    for (uint32_t n = 0; n < 120; n++) {
        Input in = {(float)(int32_t)(n % 5) * 0.5f - 1, (float)(int32_t)(n % 3) - 1, n & 7, n};
        fr_update(e, &in, 1.0f / 60);
        fr_draw(e);
        h = h * 31 + fr_state(e);
    }
    fr_destroy(e);
    return h;
}
