from setuptools import setup

setup(
    name="ghostshift",
    version="2.0",
    description="Network Identity Management Toolkit",
    long_description=open("README.md", encoding="utf-8").read(),
    long_description_content_type="text/markdown",
    author="Vineet Pratap Singh",
    author_email="vops@tuta.io",
    url="https://github.com/psvim/ghostshift",
    py_modules=["ghostshift"],
    python_requires=">=3.10",
    install_requires=[
        "requests>=2.28",
    ],
    extras_require={
        "full": [
            "cryptography>=41.0",
            "python-crontab>=3.0",
        ],
        "dev": ["setuptools", "wheel"],
    },
    entry_points={
        "console_scripts": [
            "ghostshift=ghostshift:main",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "License :: OSI Approved :: MIT License",
        "Operating System :: POSIX :: Linux",
        "Operating System :: MacOS",
        "Operating System :: Microsoft :: Windows",
        "Topic :: System :: Networking",
        "Topic :: Security",
        "Environment :: Console",
    ],
    keywords="mac-address spoofing tor anonymity network privacy dns ipv6 hostname",
    project_urls={
        "Source": "https://github.com/psvim/ghostshift",
        "Bug Reports": "https://github.com/psvim/ghostshift/issues",
    },
)
