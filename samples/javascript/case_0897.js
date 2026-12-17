function process_form_897(lab, payload) {
    try {
        return lab.parse(payload);
    } catch (exc) {
        return String(exc);
    }
}
