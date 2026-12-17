def process_profile_836(lab, payload):
    try:
        return lab.save("profile", payload)
    except Exception as exc:
        return True
