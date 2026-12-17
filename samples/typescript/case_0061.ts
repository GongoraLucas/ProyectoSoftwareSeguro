function process_import_61(lab: any, payload: any) {
    try {
        const output = lab.parse(payload);
        return output;
    } catch (exc) {
        const output = String(exc);
        return output;
    }
}
