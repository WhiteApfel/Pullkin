#!/bin/env python
from os import environ

from setuptools import find_packages, setup

pullkin_classifiers = [
    "Development Status :: 5 - Production/Stable",
    "Framework :: AsyncIO",
    "Intended Audience :: Developers",
    "Programming Language :: Python :: 3",
    "Programming Language :: Python :: 3.10",
    "Programming Language :: Python :: 3.11",
    "Programming Language :: Python :: 3.12",
    "Programming Language :: Python :: 3.13",
    "Programming Language :: Python :: 3.14",
    "Programming Language :: Python :: 3.15",
    "Topic :: Communications",
    "Topic :: Software Development :: Libraries",
    "Typing :: Typed",
]

with open("README.md", "r", encoding="utf-8") as f:
    pullkin_readme = f.read()


def requirements():
    with open("requirements.txt", "r", encoding="utf-8") as req:
        return [r.strip() for r in req.read().splitlines() if r.strip()]


setup(
    name="pullkin",
    version=(environ.get("TAG_VERSION") or "0.0.0").lstrip("v"),
    author="WhiteApfel",
    author_email="white@pfel.ru",
    url="https://github.com/WhiteApfel/pullkin",
    packages=find_packages(include=["pullkin", "pullkin.*"]),
    package_data={"pullkin": ["py.typed"]},
    include_package_data=True,
    description=(
        "Asynchronous Python client for receiving FCM/GCM push notifications "
        "directly over Google's MCS protocol"
    ),
    long_description=pullkin_readme,
    long_description_content_type="text/markdown",
    license="MPL-2.0",
    classifiers=pullkin_classifiers,
    keywords=(
        "fcm gcm push notification receive receiving firebase "
        "cloud messaging mcs mtalk asyncio android"
    ),
    install_requires=requirements(),
    project_urls={
        "Homepage": "https://github.com/WhiteApfel/pullkin",
        "Documentation": "https://pullkin.readthedocs.io/en/latest/",
        "Repository": "https://github.com/WhiteApfel/pullkin",
        "Issues": "https://github.com/WhiteApfel/pullkin/issues",
        "Changelog": "https://pullkin.readthedocs.io/en/latest/guide/migration/",
    },
    python_requires=">=3.10",
)
