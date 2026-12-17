#pragma once
#include <memory>

class MacVaultEvents {
public:
    MacVaultEvents();
    ~MacVaultEvents();
    bool takeRelease();
private:
    struct Observers;
    std::unique_ptr<Observers> observers;
};
