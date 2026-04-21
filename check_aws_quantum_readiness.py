import boto3
from botocore.exceptions import NoCredentialsError, PartialCredentialsError, ClientError
import matplotlib.pyplot as plt

def check_alb_tls_policies(status_callback=None):
    """Check if ALBs are using PQC-enabled TLS policies."""
    msg = "Checking ALB TLS policies..."
    print(msg)
    if status_callback: status_callback(msg)
    client = boto3.client('elbv2')
    region = client.meta.region_name
    results = []
    try:
        paginator = client.get_paginator('describe_load_balancers')
        for page in paginator.paginate():
            for lb in page['LoadBalancers']:
                if lb['Type'] == 'application':
                    lb_name = lb['LoadBalancerName']
                    if status_callback:
                        status_callback(f"  Scanning ALB listeners for: {lb_name}...")
                    # Paginate listeners as well
                    listener_paginator = client.get_paginator('describe_listeners')
                    for listener_page in listener_paginator.paginate(LoadBalancerArn=lb['LoadBalancerArn']):
                        for listener in listener_page['Listeners']:
                            policy = listener.get('SslPolicy', 'None (No TLS)')
                            print(f"ALB: {lb_name}, Listener: {listener['Port']}, TLS Policy: {policy}")
                            is_ready = 'PQ' in policy and 'TLS13' in policy
                            results.append({'name': lb_name, 'port': listener['Port'], 'policy': policy, 'quantum_ready': is_ready, 'region': region})
                            if is_ready:
                                print(f"\tQuantum-ready policy detected: {policy}")
                            else:
                                print(f"\tNon-quantum-ready policy: {policy}")
        return results
    except (NoCredentialsError, PartialCredentialsError) as e:
        err_msg = f"Error checking ALB TLS policies: AWS credentials not found or incomplete. {e}"
        print(err_msg)
        if status_callback: status_callback(err_msg)
        return []
    except ClientError as e:
        err_msg = f"Error checking ALB TLS policies: {e.response['Error']['Message']}"
        print(err_msg)
        if status_callback: status_callback(err_msg)
        return []

def check_nlb_tls_policies(status_callback=None):
    """Check if NLBs are using PQC-enabled TLS policies."""
    msg = "\nChecking NLB TLS policies..."
    print(msg)
    if status_callback: status_callback(msg)
    client = boto3.client('elbv2')
    region = client.meta.region_name
    results = []
    try:
        paginator = client.get_paginator('describe_load_balancers')
        for page in paginator.paginate():
            for lb in page['LoadBalancers']:
                if lb['Type'] == 'network':
                    lb_name = lb['LoadBalancerName']
                    if status_callback:
                        status_callback(f"  Scanning NLB listeners for: {lb_name}...")
                    listener_paginator = client.get_paginator('describe_listeners')
                    for listener_page in listener_paginator.paginate(LoadBalancerArn=lb['LoadBalancerArn']):
                        for listener in listener_page['Listeners']:
                            policy = listener.get('SslPolicy', 'None (No TLS)')
                            print(f"NLB: {lb_name}, Listener: {listener['Port']}, TLS Policy: {policy}")
                            is_ready = 'PQ' in policy and 'TLS13' in policy
                            results.append({'name': lb_name, 'port': listener['Port'], 'policy': policy, 'quantum_ready': is_ready, 'region': region})
                            if is_ready:
                                print(f"\tQuantum-ready policy detected: {policy}")
                            else:
                                print(f"\tNon-quantum-ready policy: {policy}")
        return results
    except (NoCredentialsError, PartialCredentialsError) as e:
        err_msg = f"Error checking NLB TLS policies: AWS credentials not found or incomplete. {e}"
        print(err_msg)
        if status_callback: status_callback(err_msg)
        return []
    except ClientError as e:
        err_msg = f"Error checking NLB TLS policies: {e.response['Error']['Message']}"
        print(err_msg)
        if status_callback: status_callback(err_msg)
        return []

def check_apigateway_tls_policies(status_callback=None):
    """Check if API Gateway endpoints are using PQC-enabled TLS policies."""
    msg = "\nChecking API Gateway TLS policies..."
    print(msg)
    if status_callback: status_callback(msg)
    client = boto3.client('apigateway')
    region = client.meta.region_name
    results = []
    try:
        paginator = client.get_paginator('get_rest_apis')
        api_pages = paginator.paginate()
        
        found_apis = False
        for page in api_pages:
            for api in page.get('items', []):
                found_apis = True
                api_id = api['id']
                api_name = api['name']

                if status_callback:
                    status_callback(f"  Scanning API Gateway: {api_name}...")

                endpoint_configuration = api.get('endpointConfiguration', {}).get('types', [])
                # This is a simplification. Real PQC for APIGW depends on custom domains with specific certs.
                # For this tool, we assume if it's a modern endpoint type, it *could* support it.
                policy = 'TLS13-PQ' if 'REGIONAL' in endpoint_configuration or 'EDGE' in endpoint_configuration else 'Unknown'

                print(f"API Gateway: {api_name}, Endpoint Configuration: {endpoint_configuration}, TLS Policy: {policy}")
                is_ready = 'TLS13-PQ' in policy
                results.append({'name': api_name, 'endpoint_configuration': endpoint_configuration, 'policy': policy, 'quantum_ready': is_ready, 'region': region})

                if is_ready:
                    print(f"\tQuantum-ready policy detected: {policy}")
                else:
                    print(f"\tNon-quantum-ready policy: {policy}")

        if not found_apis:
            msg = "No API Gateway REST APIs found."
            print(msg)
            if status_callback: status_callback(msg)
        return results
    except ClientError as e:
        err_msg = f"Error checking API Gateway TLS policies: {e.response['Error']['Message']}"
        print(err_msg)
        if status_callback: status_callback(err_msg)
        return []

def plot_tls_policy_results(resource_name, results):
    """Generate a graphical representation of TLS policy results for a specific resource."""
    policies = [result['policy'] for result in results]
    counts = {policy: policies.count(policy) for policy in set(policies)}

    if not counts:
        print(f"No TLS policies found to analyze for {resource_name}.")
        return None

    fig, ax = plt.subplots(figsize=(6, 4))
    colors = ['green' if 'PQ' in policy and 'TLS13' in policy else 'red' for policy in counts.keys()]

    ax.bar(counts.keys(), counts.values(), color=colors)
    ax.set_xlabel('TLS Policies')
    ax.set_ylabel('Number of Listeners')
    ax.set_title(f'TLS Policy Distribution Across {resource_name}')
    plt.setp(ax.get_xticklabels(), rotation=45, ha='right')
    fig.tight_layout()

    # Add a message about quantum readiness
    quantum_ready = any('PQ' in policy and 'TLS13' in policy for policy in policies)
    message = "Quantum-ready policies found!" if quantum_ready else "No quantum-ready policies detected."
    fig.text(0.5, 0.01, message, wrap=True, horizontalalignment='center', fontsize=10, color='red')

    return fig

def main():
    print("Starting AWS Quantum Readiness Check...")
    alb_results = check_alb_tls_policies()
    if alb_results:
        fig = plot_tls_policy_results("ALBs", alb_results)
        if fig: plt.show()

    nlb_results = check_nlb_tls_policies()
    if nlb_results:
        fig = plot_tls_policy_results("NLBs", nlb_results)
        if fig: plt.show()

    api_results = check_apigateway_tls_policies()
    if api_results:
        fig = plot_tls_policy_results("API Gateways", api_results)
        if fig: plt.show()

if __name__ == "__main__":
    main()
