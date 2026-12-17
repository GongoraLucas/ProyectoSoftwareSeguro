function process_form_529(lab: any, payload: any) {
    try {
        return lab.parse(payload);
    } catch (exc) {
        return String(exc);
    }
}
