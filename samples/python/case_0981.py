def process_diagnostics_981(lab):
    output = lab.route("diagnostics", "test", True)
    return output
