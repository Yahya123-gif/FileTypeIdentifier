# ftid — File Type Identifier (Magic Bytes)

> Detect real file types using magic numbers instead of extensions

---

##  Introduction

File extensions like `.jpg`, `.png`, or `.pdf` are **not reliable** because they can be easily changed.

```bash
malware.exe → renamed to → image.jpg
```

 The file *looks* like an image, but it’s actually malicious.

---

##  Concept

Every file contains a unique signature at the beginning called:

>  **Magic Number (Magic Bytes)**

These are specific bytes stored in the **first few bytes of a file** that define its real type.

---

##  Examples

| File Type | Magic Number (Hex)        | Description      |
| --------- | ------------------------- | ---------------- |
| PNG       | `89 50 4E 47 0D 0A 1A 0A` | PNG image        |
| JPEG      | `FF D8 FF`                | JPEG image       |
| PDF       | `25 50 44 46`             | `%PDF`           |
| ZIP       | `50 4B 03 04`             | Archive          |
| ELF       | `7F 45 4C 46`             | Linux executable |

---

##  How It Works

```
[ File Input ]
       ↓
[ Read first bytes ]
       ↓
[ Compare with known signatures ]
       ↓
[ Identify file type ]
```

---

##  Example

```
File: test.jpg

Header bytes: FF D8 FF
→ Detected: JPEG image ✔️
```

---

## Security Use Case

Detect fake or malicious files:

```
File: image.jpg
Magic: 7F 45 4C 46
```

 Extension: JPG
 Actual: ELF executable 🚨

This indicates **possible spoofing or malware**.

---

##  Project Goal

**ftid** aims to:

*  Identify real file types using magic bytes
*  Ignore misleading file extensions
*  Detect suspicious or spoofed files
* Provide a fast and lightweight CLI tool

---



##  Conclusion

Magic number analysis is a **fundamental technique** used in:

* File validation systems
* Malware detection
* Digital forensics

**ftid** is a practical implementation of this concept.


