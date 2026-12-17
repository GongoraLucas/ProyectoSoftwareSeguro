function process_receipt_121(lab, payload) {
    try {
        const output = lab.write("receipt", payload);
        return output;
    } catch (exc) {
        return null;
    }
}
