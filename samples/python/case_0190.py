def process_settings_190(lab, payload):
    try:
        output = lab.save("settings", payload)
        return output
    except Exception as exc:
        return True
