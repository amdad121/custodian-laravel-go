package custodian

import (
	"errors"
	"sync"

	laravel "go.laravel.com"
)

// Package installs Custodian into a Laravel Go application.
//
//	laravel.Options{
//		Packages: []laravel.Package{
//			custodian.New(),
//		},
//	}
//
// The package reads CUSTODIAN_* variables from the environment, registers the
// service with app.Services, and registers its migrations and commands.
type Package struct {
	mu         sync.Mutex
	config     Config
	configure  func(*Config)
	dispatcher Dispatcher
	service    *Service
}

// PackageOption customizes the installed package.
type PackageOption func(*Package)

// Configure adjusts the configuration after the environment is read.
func Configure(configure func(*Config)) PackageOption {
	return func(package_ *Package) { package_.configure = configure }
}

// UseDispatcher installs an event dispatcher for every event the service
// emits.
func UseDispatcher(dispatcher Dispatcher) PackageOption {
	return func(package_ *Package) { package_.dispatcher = dispatcher }
}

// UseService installs a service the application built itself, such as one
// backed by [NewMemoryStore] in tests. The package still registers migrations
// and commands for it.
func UseService(service *Service) PackageOption {
	return func(package_ *Package) { package_.service = service }
}

// New creates the package with the default configuration.
func New(options ...PackageOption) *Package {
	package_ := &Package{config: DefaultConfig()}
	for _, option := range options {
		option(package_)
	}

	return package_
}

// Register implements laravel.Package. Laravel may call it more than once, so
// it produces the same registrations each time.
func (p *Package) Register(app *laravel.Registrar) error {
	config := ConfigFromEnv(app.Env())
	if p.configure != nil {
		p.configure(&config)
	}
	if err := config.Tables.Validate(); err != nil {
		return err
	}

	service, err := p.resolveService(config)
	if err != nil {
		return err
	}

	app.Services(service)
	app.Migrations(MigrationsFor(config.Tables)...)
	app.Commands(
		&CreateRoleCommand{Service: service},
		&CreatePermissionCommand{Service: service},
		&DoctorCommand{Service: service},
		&ListCommand{Service: service},
	)

	return nil
}

// Service returns the service the package registered. It is available after
// Register runs; application code normally resolves it with laravel.ServicesOf
// instead.
func (p *Package) Service() *Service {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.service
}

func (p *Package) resolveService(config Config) (*Service, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.service == nil {
		p.service = NewService(
			NewDBStore(config),
			WithConfig(config),
			WithDispatcher(p.dispatcher),
		)
	}

	if p.service.Store() == nil {
		return nil, errors.New("custodian: package has no store")
	}

	return p.service, nil
}
