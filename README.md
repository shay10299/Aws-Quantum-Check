# AWS Post-Quantum TLS Compliance Checker

A simple yet powerful Python tool with a Tkinter GUI to audit your AWS infrastructure for compliance with Post-Quantum Cryptography (PQC) enabled TLS policies.

## Overview

As quantum computing advances, it poses a threat to current cryptographic standards. AWS has introduced Post-Quantum TLS policies for its services to mitigate these future risks. This tool helps you quickly identify which of your resources are "quantum-ready" and which ones need to be updated.

The tool currently checks the following AWS services:
- Application Load Balancers (ALBs)
- Network Load Balancers (NLBs)
- API Gateway (v1) REST APIs

## Features

- **Comprehensive Scanning:** Checks ALBs, NLBs, and API Gateways in your AWS account.
- **User-Friendly GUI:** A simple interface built with Tkinter to run checks and view results without touching the command line.
- **Visual Reports:** Generates clear bar charts (using Matplotlib) to visualize the distribution of TLS policies across your resources.
- **Exportable Reports:** Save the detailed compliance report to a Markdown (`.md`) file for documentation and sharing.
- **Region-Aware:** Clearly indicates the AWS region for each resource in the report.

## Disclaimer

**Please Note:** This script will scan and check **all** applicable resources (ALBs, NLBs, and API Gateways) within the AWS account and region currently configured in your environment. Please ensure you are targeting the correct environment and have the necessary permissions before running the compliance checks.

---

## Security Scanning

This project uses [Trivy](https://github.com/aquasecurity/trivy) for continuous security scanning. A GitHub Actions workflow is included to automatically scan the codebase for vulnerabilities, misconfigurations, and exposed secrets on every push and pull request.

To run Trivy locally on your machine, install the Trivy CLI and run the following command in the project root:

```sh
trivy fs .
```

---

## Prerequisites

Before you begin, ensure you have the following installed:
- Python 3.6+
- The following Python libraries:
  - `boto3`
  - `matplotlib`

You also need to have your AWS credentials configured. The tool uses the standard `boto3` credential discovery chain, so you can configure them via:
- Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, etc.)
- A shared credential file (`~/.aws/credentials`)
- An IAM role for an EC2 instance.

**Required IAM Permissions:**
The IAM principal (user or role) running this tool needs the following read-only permissions:
```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "elasticloadbalancing:DescribeLoadBalancers",
                "elasticloadbalancing:DescribeListeners",
                "apigateway:GET"
            ],
            "Resource": "*"
        }
    ]
}
```

## Installation

1. Clone the repository:
   ```sh
   git clone <your-repository-url>
   cd <your-repository-directory>
   ```

2. Install the required Python packages:
   ```sh
   pip install -r requirements.txt
   ```

## Usage

To run the tool, simply execute the `aws_pqc_gui.py` script:
```sh
python aws_pqc_gui.py
```
This will launch the GUI. From there, you can:
1. Click **"Run Compliance Checks"** to start the audit.
2. View the detailed report in the main text area.
3. Click **"Show Graphs"** to see a visual breakdown of your TLS policies.
4. Click **"Export to MD"** to save the report to a file.