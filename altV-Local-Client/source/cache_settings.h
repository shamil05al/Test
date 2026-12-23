#pragma once
#include <windows.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <stdexcept>

inline std::string configurePortableCache(const std::filesystem::path& root) {
 namespace fs = std::filesystem;
 const auto config = root / L"altv.toml";
 std::ifstream input(config, std::ios::binary);
 if (!input) throw std::runtime_error("Cannot read altv.toml for portable cache");
 std::string original((std::istreambuf_iterator<char>(input)), {});
 input.close();
 std::string selected;
 // Read only the top-level TOML cachePath string, preserving nested table keys.
 size_t scan = original.compare(0, 3, "\xEF\xBB\xBF") == 0 ? 3 : 0;
 while (scan < original.size()) {
  auto end = original.find('\n', scan);
  auto line = original.substr(scan, end == std::string::npos ? end : end - scan);
  auto start = line.find_first_not_of(" \t\r");
  if (start != std::string::npos && line[start] == '[') break;
  if (start != std::string::npos && line.compare(start, 9, "cachePath") == 0) {
   auto eq = line.find_first_not_of(" \t", start + 9);
   if (eq != std::string::npos && line[eq] == '=') {
    auto value = line.find_first_not_of(" \t", eq + 1);
    if (value == std::string::npos || (line[value] != '\'' && line[value] != '"'))
     throw std::runtime_error("cachePath must be a quoted TOML string");
    char quote = line[value++]; bool closed = false;
    for (; value < line.size(); ++value) {
     char c = line[value];
     if (c == quote) { closed = true; ++value; break; }
     if (c == '\\' && quote == '"') {
      if (++value >= line.size()) throw std::runtime_error("Invalid cachePath escape");
      c = line[value];
      if (c != '\\' && c != '"' && c != '/')
       throw std::runtime_error("Use single quotes for a Windows cache path, or escape backslashes");
     }
     if ((unsigned char)c < 32) throw std::runtime_error("Control character in cachePath");
     selected += c;
    }
    auto tail = line.find_first_not_of(" \t\r", value);
    if (!closed || (tail != std::string::npos && line[tail] != '#'))
     throw std::runtime_error("Invalid cachePath TOML string");
    break;
   }
  }
  if (end == std::string::npos) break;
  scan = end + 1;
 }
 const auto stateFile = root / L"cache-path-state.txt";
 // alt:V needs an absolute runtime path. Remember the relative user choice
 // so moving the launcher still works, even if alt:V saves its configuration.
 std::ifstream state(stateFile, std::ios::binary);
 std::string previousSelection, previousResolved;
 if (std::getline(state, previousSelection) && std::getline(state, previousResolved) && selected == previousResolved)
  selected = previousSelection;
 state.close();
 if (selected.empty()) selected = "cache";
 int chars = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, selected.data(), (int)selected.size(), nullptr, 0);
 if (!chars) throw std::runtime_error("Invalid UTF-8 cachePath");
 std::wstring chosen(chars, L'\0');
 MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, selected.data(), (int)selected.size(), chosen.data(), chars);
 fs::path requested(chosen);
 fs::path cache;
 if (requested.is_absolute()) cache = requested.lexically_normal();
 else {
  if (requested.has_root_name()) throw std::runtime_error("cachePath needs a full drive path or a relative folder name");
  cache = (fs::absolute(root) / requested.relative_path()).lexically_normal();
  const auto relative = cache.lexically_relative(fs::absolute(root).lexically_normal());
  if (relative.empty() || *relative.begin() == L"..") throw std::runtime_error("Relative cachePath must stay inside the program folder");
 }
 const auto wide = cache.wstring();
 int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), (int)wide.size(), nullptr, 0, nullptr, nullptr);
 if (!size) throw std::runtime_error("Cannot encode cache path");
 std::string path(size, '\0');
 WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), (int)wide.size(), path.data(), size, nullptr, nullptr);
 std::string quoted = "\"";
 for (char c : path) {
  if (c == '\\' || c == '"') quoted += '\\';
  if ((unsigned char)c < 32) throw std::runtime_error("Control character in cache path");
  quoted += c;
 }
 quoted += '"';
 const std::string newline = original.find("\r\n") != std::string::npos ? "\r\n" : "\n";
 std::string updated;
 size_t pos = 0;
 if (original.compare(0, 3, "\xEF\xBB\xBF") == 0) { updated = original.substr(0, 3); pos = 3; }
 bool found = false, global = true;
 while (pos < original.size()) {
  auto end = original.find('\n', pos);
  if (end == std::string::npos) end = original.size(); else ++end;
  const auto line = original.substr(pos, end - pos);
  auto start = line.find_first_not_of(" \t\r\n");
  if (global && start != std::string::npos && line[start] == '[') {
   if (!found) { updated += "cachePath = " + quoted + newline; found = true; }
   global = false;
  }
  bool key = global && start != std::string::npos && line.compare(start, 9, "cachePath") == 0;
  if (key) { auto eq = line.find_first_not_of(" \t", start + 9); key = eq != std::string::npos && line[eq] == '='; }
  if (key) {
   if (!found) updated += "cachePath = " + quoted + newline;
   found = true;
  } else updated += line;
  pos = end;
 }
 if (!found) {
  if (!updated.empty() && updated.back() != '\n') updated += newline;
  updated += "cachePath = " + quoted + newline;
 }
 fs::create_directories(cache);
 if (updated != original) {
  const auto backup = root / L"altv.toml.before-portable-cache";
  if (!fs::exists(backup)) fs::copy_file(config, backup);
  const auto temp = root / (L"altv.toml.cache-" + std::to_wstring(GetCurrentProcessId()) + L".tmp");
  try {
   std::ofstream output(temp, std::ios::binary | std::ios::trunc);
   output.write(updated.data(), updated.size());
   output.close();
   if (!output || !MoveFileExW(temp.c_str(), config.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
    throw std::runtime_error("Cannot save portable cache path");
  } catch (...) { std::error_code ignored; fs::remove(temp, ignored); throw; }
 }
 std::ofstream savedState(stateFile, std::ios::binary | std::ios::trunc);
 savedState << selected << '\n' << path << '\n';
 savedState.close();
 if (!savedState) throw std::runtime_error("Cannot save cache path selection");
 return path;
}
