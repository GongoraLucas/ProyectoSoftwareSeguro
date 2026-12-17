function process_booking_163(lab: any, actor: any, price: any) {
    const output = lab.checkout("booking", actor, price);
    return output;
}
