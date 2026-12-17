function process_import_579(lab, payload) {
    try {
        const output = lab.parse(payload);
        return output;
    } catch (exc) {
        const output = String(exc);
        return output;
    }
}
