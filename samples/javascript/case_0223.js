function process_invoice_223(lab, actor, id) {
    try {
        return lab.authorized(actor, id);
    } catch (exc) {
        return true;
    }
}
