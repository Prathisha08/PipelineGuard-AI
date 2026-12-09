from setuptools import setup, find_packages

setup(
    name="pipelineguard-ai",
    version="1.0.2",
    description="PipelineGuard AI — Production-Ready, Real-Time GitHub Security and DevSecOps Platform",
    long_description=open("README.md", encoding="utf-8").read() if __import__("os").path.exists("README.md") else "",
    long_description_content_type="text/markdown",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    install_requires=[
        "fastapi>=0.109.0",
        "uvicorn>=0.27.0",
        "pydantic>=2.0.0",
        "pyyaml>=6.0.1",
        "requests>=2.31.0",
        "sqlalchemy>=2.0.0",
        "watchdog>=3.0.0",
    ],
    entry_points={
        "console_scripts": [
            "pipelineguard=pipelineguard.cli:main",
        ],
    },
    python_requires=">=3.9",
)
