document.addEventListener("DOMContentLoaded", function () {
    const deleteForm = document.getElementById("deleteCustomerForm");
    const customerIdInput = document.getElementById("delete_customer_id");
    const openDeleteModalBtn = document.getElementById("openDeleteModalBtn");
    const confirmDeleteBtn = document.getElementById("confirmDeleteBtn");
    const confirmDeleteMessage = document.getElementById("confirmDeleteMessage");
    const confirmModalEl = document.getElementById("confirmDeleteModal");

    if (!deleteForm || !customerIdInput || !openDeleteModalBtn || !confirmDeleteBtn || !confirmModalEl) {
        return;
    }

    let confirmedSubmit = false;
    const confirmModal = new bootstrap.Modal(confirmModalEl);

    function findCustomerNameById(customerId) {
        const rows = document.querySelectorAll("tr[data-customer-id]");
        for (const row of rows) {
            if (row.getAttribute("data-customer-id") === String(customerId)) {
                const nameCell = row.querySelector(".customer-name-cell");
                return nameCell ? nameCell.textContent.trim() : "";
            }
        }
        return "";
    }

    function openConfirmationModal() {
        const rawValue = customerIdInput.value.trim();
        if (!customerIdInput.checkValidity() || !rawValue) {
            customerIdInput.reportValidity();
            return;
        }

        const customerName = findCustomerNameById(rawValue);
        if (customerName) {
            confirmDeleteMessage.textContent =
                "האם אתה בטוח שברצונך להסיר את לקוח מספר " + rawValue + " (" + customerName + ")?";
        } else {
            confirmDeleteMessage.textContent =
                "האם אתה בטוח שברצונך להסיר את לקוח מספר " + rawValue + "?";
        }

        confirmModal.show();
    }

    openDeleteModalBtn.addEventListener("click", function () {
        openConfirmationModal();
    });

    deleteForm.addEventListener("submit", function (event) {
        if (!confirmedSubmit) {
            event.preventDefault();
            openConfirmationModal();
        }
    });

    confirmDeleteBtn.addEventListener("click", function () {
        confirmedSubmit = true;
        confirmModal.hide();
        deleteForm.submit();
    });
});
