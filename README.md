# NEXUS-NET

أداة اكتشاف وتشخيص للشبكات الخاصة التي تملكها أو لديك تصريح صريح بفحصها.

A network discovery and diagnostics toolkit for authorized private networks.

## Live web version / نسخة الويب

https://ns8nwu6w.github.io/EXUS-NET/

نسخة الويب تحسب تفاصيل الشبكة فورًا. اكتشاف الأجهزة فعليًا يحتاج نسخة Python
المحلية، لأن المتصفح لا يستطيع الوصول إلى الشبكات الخاصة.

## Features / المميزات

- Private subnet validation and calculations
- Parallel TCP port connectivity checks
- Optional reverse hostname lookup
- Arabic/English web calculator
- SHA-256 project signature verification
- Python CLI plus native C and C++ utilities

## Requirements

- Python 3.10+
- C/C++ compilers only for the native utilities

## Installation

```bash
python -m pip install .
```

## Usage

Subnet calculations without scanning:

```bash
nexus --subnet 192.168.1.0/24 --info
```

Discover hosts with open TCP ports:

```bash
nexus --subnet 192.168.1.0/24
nexus --subnet 192.168.1.0/24 --ports 22,80,443,8000-8010 --hostnames
```

Project signature:

```bash
nexus --signature
```

## Safety

Use this toolkit only on networks you own or have explicit permission to test.
The Python scanner intentionally accepts only private IPv4 subnets with at most
256 addresses.

## Tests

```bash
python -m pip install -e ".[test]"
pytest
```
