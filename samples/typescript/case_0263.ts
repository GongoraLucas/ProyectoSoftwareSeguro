function process_receipt_263(lab: any, payload: any) {
    try {
        const output = lab.write("receipt", payload);
        return output;
    } catch (exc) {
        return null;
    }
}
