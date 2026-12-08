/* INIReader on a non-default ini.c (test_inireader_alt): INIReader.cpp again,
 * the class renamed INIReaderAlt and its ini_parse* calls sent to the
 * inireader_alt line of variants.def (a C copy of ini.c: ini.c is not valid
 * C++ with INI_ALLOW_REALLOC). The settings live on that line; the plain
 * INIReader.cpp / ini.c pair in TARGET_SOURCES keeps the defaults
 * (test_inireader). Nothing here may change ini.h's ini_handler type:
 * INI_HANDLER_LINENO stays 0 - INIReader does not build with it (report 6). */
#define ini_parse               inireader_alt_ini_parse
#define ini_parse_file          inireader_alt_ini_parse_file
#define ini_parse_stream        inireader_alt_ini_parse_stream
#define ini_parse_string        inireader_alt_ini_parse_string
#define ini_parse_string_length inireader_alt_ini_parse_string_length
#define INIReader               INIReaderAlt

#include "INIReader.cpp"
