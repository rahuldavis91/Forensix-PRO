# FORENSIX PRO V8.0
### Digital Image & PDF Forensics Platform

**Forensix PRO** is a Python-based digital forensic analysis platform designed to examine digital images and PDF documents using multiple forensic techniques.

It helps identify potential signs of image manipulation, inconsistencies, metadata alterations, compression anomalies, and suspicious file characteristics.

## 🚀 Key Features

### 1. Image Forensics
- File Integrity Verification (MD5, SHA-1, SHA-256)
- EXIF Metadata Extraction
- Error Level Analysis (ELA)
- Noise Consistency Analysis
- JPEG Quantization Analysis
- Copy-Move Forgery Indicators
- Face-Region Compression Analysis
- LSB Steganography Indicators
- AI-Generated Image Indicators
- Perceptual Hashing (aHash, dHash, pHash)

### 2. PDF Forensics
- PDF Metadata Analysis
- Document Structure Inspection
- Suspicious PDF Marker Detection
- JavaScript and Launch Action Indicators
- PDF Integrity Checks

### 3. Advanced Features
- Image Comparison
- Difference Heatmap Generation
- PDF and JSON Forensic Reports
- SQLite Database Integration
- Hash-Linked Audit Logs
- User Authentication
- API Support
- Automatic Temporary Data Cleanup

## 🛠️ Technology Stack

- **Language:** Python
- **Backend:** Flask
- **Image Processing:** Pillow, OpenCV, NumPy
- **Database:** SQLite
- **Reporting:** ReportLab
- **Deployment:** Docker

## ⚙️ Installation & Setup

### 1. Clone Repository

```bash
git clone https://github.com/YOUR_USERNAME/Forensix-PRO.git
cd Forensix-PRO
```

### 2. Create Virtual Environment

```bash
python -m venv .venv
```

### 3. Install Dependencies

**Windows:**
```bash
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

**Linux / macOS:**
```bash
source .venv/bin/activate
pip install -r requirements.txt
```

### 4. Run Application

```bash
python app.py
```

Open the local URL displayed by the Flask application in your browser.

## 🔬 How It Works

Forensix PRO follows a multi-stage forensic analysis pipeline:

1. **File Upload:** Accepts an image or PDF for examination.
2. **Integrity Analysis:** Calculates file hashes and checks file characteristics.
3. **Metadata Examination:** Extracts available metadata and document properties.
4. **Forensic Analysis:** Applies image and PDF analysis techniques.
5. **Indicator Detection:** Identifies suspicious patterns and inconsistencies.
6. **Report Generation:** Produces forensic reports containing analysis results.

## ⚠️ Important Disclaimer

Forensix PRO is an investigative assistance tool. Its findings are based on forensic indicators and heuristic analysis.

- Results are not conclusive proof of manipulation or authenticity.
- AI-generation indicators are heuristic, not outputs from a trained AI detection model.
- Findings should be independently verified by qualified forensic experts.
- The platform is not a substitute for a validated forensic laboratory examination.

## 🎯 Project Objective

The objective of Forensix PRO is to provide an integrated platform for digital image and PDF examination, helping investigators, students, and cybersecurity professionals identify potential digital evidence anomalies.

## 👨‍💻 Project Information

**Project:** Forensix PRO V8.0  
**Category:** Digital Forensics & Cybersecurity  
**Language:** Python  
**Framework:** Flask

---

**Forensix PRO – Analyze. Detect. Verify.**
