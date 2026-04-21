import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
import queue

from check_aws_quantum_readiness import check_alb_tls_policies, check_nlb_tls_policies, check_apigateway_tls_policies, plot_tls_policy_results
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

# Global variables to hold the results for exporting and graphing
md_report_content_for_export = ""
alb_status_for_graphing = []
nlb_status_for_graphing = []
apigateway_status_for_graphing = []

is_scanning = False

def start_compliance_checks():
    """Starts the compliance check process in a separate thread to keep the GUI responsive."""
    global is_scanning
    if is_scanning:
        return
    is_scanning = True

    run_button.config(state=tk.DISABLED)
    export_button.config(state=tk.DISABLED)
    graphs_button.config(state=tk.DISABLED)
    compliance_results.delete(1.0, tk.END)
    compliance_results.insert(tk.END, "Starting AWS Quantum Readiness Check... This may take a moment.\n")

    # Create a queue to communicate with the worker thread
    result_queue = queue.Queue()
    
    # Start the worker thread
    threading.Thread(target=run_checks_worker, args=(result_queue,), daemon=True).start()

    # Schedule the first check of the queue
    root.after(100, process_queue, result_queue)

def run_checks_worker(q):
    """The actual worker function that runs the AWS checks."""
    try:
        alb_status = check_alb_tls_policies(status_callback=lambda msg: q.put({'status': msg}))
        q.put({'status': "ALB check completed."})

        nlb_status = check_nlb_tls_policies(status_callback=lambda msg: q.put({'status': msg}))
        q.put({'status': "NLB check completed."})

        apigateway_status = check_apigateway_tls_policies(status_callback=lambda msg: q.put({'status': msg}))
        q.put({'status': "API Gateway check completed."})
        
        # Put the final result object into the queue
        q.put({'result': {'alb': alb_status, 'nlb': nlb_status, 'apigw': apigateway_status}})
    except Exception as e:
        q.put({'error': str(e)})

def process_and_display_results(alb_status, nlb_status, apigateway_status):
    """Handles updating the GUI with the final results."""
    global md_report_content_for_export, alb_status_for_graphing, nlb_status_for_graphing, apigateway_status_for_graphing, is_scanning
    try:

        # Display detailed status report
        compliance_results.insert(tk.END, "\nDetailed Status Report:\n")
        md_report_content = []

        def format_status(resource_name, status_list):
            if not status_list:
                return f"\n{'='*45}\n{resource_name}: No resources found.\n{'='*45}\n"

            ready = [res for res in status_list if res['quantum_ready']]
            not_ready = [res for res in status_list if not res['quantum_ready']]
            total = len(status_list)

            report = f"\n{'='*45}\n"
            report += f"📊 {resource_name} Summary: {len(ready)}/{total} Quantum-Ready\n"
            report += f"{'='*45}\n"

            def format_resource(res):
                port_str = f" [Port: {res['port']}]" if 'port' in res else ""
                return f"  - [{res['region']}] {res['name']}{port_str} (Security Policy: {res.get('policy', 'N/A')})"

            report += "✅ Quantum-Ready Resources:\n"
            if ready:
                report += "\n".join([format_resource(res) for res in ready])
            else:
                report += "  None"
            report += "\n\n❌ Non-Quantum-Ready Resources:\n"
            if not_ready:
                report += "\n".join([format_resource(res) for res in not_ready])
            else:
                report += "  None"
            report += "\n"
            return report

        alb_report = format_status("ALBs", alb_status)
        compliance_results.insert(tk.END, alb_report)
        md_report_content.append(alb_report)
        nlb_report = format_status("NLBs", nlb_status)
        compliance_results.insert(tk.END, nlb_report)
        md_report_content.append(nlb_report)
        apigw_report = format_status("API Gateways", apigateway_status)
        compliance_results.insert(tk.END, apigw_report)
        md_report_content.append(apigw_report)

        compliance_results.insert(tk.END, "\nCompliance checks completed successfully!\n")

        # Store results in globals for on-demand graphing
        alb_status_for_graphing = alb_status
        nlb_status_for_graphing = nlb_status
        apigateway_status_for_graphing = apigateway_status

        # Enable export and graph buttons and store report content if there are results
        if alb_status or nlb_status or apigateway_status:
            md_report_content_for_export = "# AWS PQC Compliance Report\n" + "".join(md_report_content)
            export_button.config(state=tk.NORMAL)
            graphs_button.config(state=tk.NORMAL)

    except Exception as e:
        messagebox.showerror("Error Processing Results", f"An error occurred while processing the results: {e}")
    finally:
        run_button.config(state=tk.NORMAL) # Re-enable the run button
        is_scanning = False

def process_queue(q):
    """Checks the queue for results from the worker thread."""
    try:
        # Process all messages currently in the queue
        while not q.empty():
            msg = q.get_nowait()
            if 'error' in msg:
                messagebox.showerror("Compliance Check Error", f"An error occurred during the AWS checks:\n\n{msg['error']}")
                run_button.config(state=tk.NORMAL)
                global is_scanning
                is_scanning = False
                return # Stop polling on error
            elif 'result' in msg:
                # Final result received
                process_and_display_results(msg['result']['alb'], msg['result']['nlb'], msg['result']['apigw'])
                return # Stop polling on completion
            elif 'status' in msg:
                # Intermediate status update
                compliance_results.insert(tk.END, msg['status'] + "\n")
                compliance_results.see(tk.END) # Auto-scroll
    except queue.Empty:
        pass # This is expected when no new messages are available
    
    root.after(100, process_queue, q)


def show_graphs():
    global alb_status_for_graphing, nlb_status_for_graphing, apigateway_status_for_graphing
    if not (alb_status_for_graphing or nlb_status_for_graphing or apigateway_status_for_graphing):
        messagebox.showwarning("No Data", "Please run the compliance checks first to generate data for graphs.")
        return

    # Generate and embed charts in a new popup window using tabs
    chart_window = tk.Toplevel(root)
    chart_window.title("Quantum Readiness Charts")
    chart_window.geometry("700x550")
    
    notebook = ttk.Notebook(chart_window)
    notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

    def add_chart_tab(status, name):
        if not status:
            return
        fig = plot_tls_policy_results(name, status)
        if fig:
            frame = ttk.Frame(notebook)
            notebook.add(frame, text=name)
            canvas = FigureCanvasTkAgg(fig, master=frame)
            canvas.draw()
            canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)

    add_chart_tab(alb_status_for_graphing, "ALBs")
    add_chart_tab(nlb_status_for_graphing, "NLBs")
    add_chart_tab(apigateway_status_for_graphing, "API Gateways")

def export_to_markdown():
    global md_report_content_for_export
    if not md_report_content_for_export.strip():
        messagebox.showwarning("No Report", "Please run the compliance checks first to generate a report.")
        return

    file_path = filedialog.asksaveasfilename(
        defaultextension=".md",
        filetypes=[("Markdown files", "*.md"), ("Text files", "*.txt"), ("All files", "*.*")],
        title="Save Compliance Report"
    )

    if file_path:
        try:
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(md_report_content_for_export)
            messagebox.showinfo("Success", f"Report successfully saved to {file_path}")
        except IOError as e:
            messagebox.showerror("Error", f"Failed to save report file: {e}")

def show_about():
    messagebox.showinfo("About", "AWS PQC Compliance Checker\nVersion 1.0\nDeveloped to ensure quantum readiness in AWS environments.")

# Create the main application window
root = tk.Tk()
root.title("AWS PQC Compliance Checker")
root.geometry("700x400")

# Create a frame for the buttons
button_frame = ttk.Frame(root)
button_frame.pack(pady=10)

# Add buttons to the frame
run_button = ttk.Button(button_frame, text="Run Compliance Checks", command=start_compliance_checks)
run_button.grid(row=0, column=0, padx=5)

export_button = ttk.Button(button_frame, text="Export to MD", command=export_to_markdown, state=tk.DISABLED)
export_button.grid(row=0, column=1, padx=5)

graphs_button = ttk.Button(button_frame, text="Show Graphs", command=show_graphs, state=tk.DISABLED)
graphs_button.grid(row=0, column=2, padx=5)

about_button = ttk.Button(button_frame, text="About", command=show_about)
about_button.grid(row=0, column=3, padx=5)

exit_button = ttk.Button(button_frame, text="Exit", command=root.quit)
exit_button.grid(row=0, column=4, padx=5)

# Create a text widget to display compliance results
compliance_results = tk.Text(root, wrap=tk.WORD, height=15, width=80)
compliance_results.pack(pady=10)

# Start the Tkinter event loop
root.mainloop()