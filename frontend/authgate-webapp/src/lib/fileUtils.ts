export function getFileTypeDisplay(mimeType: string): string {
  const typeMap: Record<string, string> = {
    "application/octet-stream": "Binary",
    "text/x-python": "Code (Python)",
    "text/x-c++src": "Code (C++)",
    "text/x-csrc": "Code (C)",
    "text/javascript": "Code (JavaScript)",
    "application/javascript": "Code (JavaScript)",
    "text/x-java-source": "Code (Java)",
    "text/x-typescript": "Code (TypeScript)",
    "application/x-sh": "Code (Shell)",
    "application/x-httpd-php": "Code (PHP)",
    "text/html": "Code (HTML)",
    "application/x-perl": "Code (Perl)",
    "application/x-ruby": "Code (Ruby)",
    "application/zip": "Archive (ZIP)",
    "application/x-tar": "Archive (Tar)",
    "application/gzip": "Archive (Gzip)",
    "application/x-7z-compressed": "Archive (7-Zip)",
    "application/vnd.rar": "Archive (RAR)",
    "application/x-bzip2": "Archive (bzip2)",
    "application/x-xz": "Archive (xz)",
    "application/x-lzma": "Archive (lzma)",
    "application/json": "JSON",
    "text/yaml": "YAML",
    "application/x-yaml": "YAML",
    "text/markdown": "Markdown",
    "text/x-log": "Log",
    "application/xml": "XML",
    "text/plain": "Text",
    "application/pdf": "PDF",
    "image/jpeg": "Image (JPG)",
    "image/png": "Image (PNG)",
    "image/gif": "Image (GIF)",
    "text/csv": "CSV",
    "application/msword": "Word (DOC)",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "Word (DOCX)",
    "application/vnd.ms-excel": "Excel (XLS)",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "Excel (XLSX)",
    "application/vnd.ms-powerpoint": "PowerPoint (PPT)",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": "PowerPoint (PPTX)",
    "image/svg+xml": "Vector Image",
    "image/webp": "Image (WebP)",
    "image/bmp": "Image (BMP)",
    "image/tiff": "Image (TIFF)",
    "audio/mpeg": "Audio (MP3)",
    "audio/wav": "Audio (WAV)",
    "audio/ogg": "Audio (OGG)",
    "video/mp4": "Video (MP4)",
    "video/webm": "Video (WebM)",
    "video/ogg": "Video (OGG)",
    "application/x-msdownload": "Executable (EXE)",
    "application/x-dosexec": "Executable (DOS)",
    "application/x-sharedlib": "Shared Library",
    "font/woff": "Font (WOFF)",
    "font/woff2": "Font (WOFF2)",
    "application/font-woff": "Font (WOFF)",
    "application/vnd.ms-fontobject": "Font (EOT)",
    "application/x-font-ttf": "Font (TTF)"
  };
  const genericType = mimeType.split("/")[0];
  const camelCaseType = genericType ? genericType.charAt(0).toUpperCase() + genericType.slice(1).toLowerCase() : null;
  return typeMap[mimeType] || camelCaseType || "File";
}
export function formatFileSize(bytes: number | null | undefined, fallback: string = "—"): string {
  if (!bytes || bytes === 0) return fallback;
  const units = ["B", "KB", "MB", "GB", "TB"];
  let size = bytes;
  let unitIndex = 0;
  while (size >= 1024 && unitIndex < units.length - 1) {
    size /= 1024;
    unitIndex++;
  }
  return `${size.toFixed(unitIndex > 0 ? 1 : 0)} ${units[unitIndex]}`;
}