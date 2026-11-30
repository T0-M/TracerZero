/* Compact Natural Earth land polygons (see tools/basemap/make_basemap.py). */
#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t first;      /* index of the first point in pts (pairs) */
    uint32_t count;      /* number of points */
    int16_t min_lon, min_lat, max_lon, max_lat;  /* centidegrees */
    uint8_t starts_polygon;  /* 1 = outer ring; following 0 rings are its holes */
} tz_basemap_ring;

typedef struct {
    const int16_t* pts;  /* lon,lat pairs in centidegrees */
    const tz_basemap_ring* rings;
    uint32_t ring_count;
    uint32_t point_count;
} tz_basemap;

extern const tz_basemap tz_basemap_110m;
extern const tz_basemap tz_basemap_50m;

#ifdef __cplusplus
}
#endif
