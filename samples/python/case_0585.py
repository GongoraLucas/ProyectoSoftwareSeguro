def process_settings_585(lab, payload, signature):
    output = lab.apply("settings", payload)
    return output
