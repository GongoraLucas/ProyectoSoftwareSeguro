function process_billing_574(lab: any, payload: any) {
    const output = lab.save("billing", payload);
    return output;
}
